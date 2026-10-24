package main

import (
	"encoding/json"
	"io"
	"net/netip"
	"time"
)

// Config holds the agent settings (all from the environment, see main.go).
type Config struct {
	Node        string
	BindIP      string
	Port        string
	DumpEvery   time.Duration
	ActiveEvery time.Duration
	AggWindow   time.Duration
	ShortBytes  uint64 // flows below this many bytes are aggregated into one line per window
	MinActive   uint64 // minimum bytes per interval for an "active" line
	LogOverlay  bool
	Tailnet     bool // also attribute traffic of Tailscale proxy pods on this node to tailnet devices
	GeoDir      string
	RulesFile   string
	Fixtures    string
}

// acctEnd is a local endpoint of a flow whose traffic is attributed to a pod (or to the node itself).
type acctEnd struct {
	ns, name, workload string
	txIsOrig           bool // this endpoint originated the connection
	peerKind           string
	peerNS             string
	peerWorkload       string
	peerCountry        string
}

type flow struct {
	id          uint32
	orig, reply Tuple
	src, dst    Endpoint
	via         string // Service the client addressed, "ns/name", when it differs from the real server
	start       time.Time
	created     time.Time
	lastChange  time.Time
	hasCounters bool
	oB, rB      uint64 // cumulative bytes, originator -> responder and back
	oP, rP      uint64
	actO, actR  uint64 // cumulative bytes at the last active tick
	seenGen     uint64
	overlay     bool
	ends        []acctEnd

	app, category string
	specific      bool
	classTries    int
}

type logEnd struct {
	Kind     string `json:"kind"`
	NS       string `json:"ns,omitempty"`
	Name     string `json:"name,omitempty"`
	Workload string `json:"workload,omitempty"`
	Owner    string `json:"owner,omitempty"`
	IP       string `json:"ip"`
	Port     uint16 `json:"port,omitempty"`
	Host     string `json:"host,omitempty"`
	Country  string `json:"country,omitempty"`
	Org      string `json:"org,omitempty"`
}

type logLine struct {
	TS         string `json:"ts"`
	Event      string `json:"event"`
	Node       string `json:"node"`
	Proto      string `json:"proto"`
	Src        logEnd `json:"src"`
	Dst        logEnd `json:"dst"`
	Via        string `json:"via_service,omitempty"`
	ExitNode   string `json:"exit_node,omitempty"`
	App        string `json:"app"`
	Category   string `json:"category"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	IntervalS  int    `json:"interval_s,omitempty"`
	TxBytes    uint64 `json:"tx_bytes"`
	RxBytes    uint64 `json:"rx_bytes"`
	TxPkts     uint64 `json:"tx_pkts,omitempty"`
	RxPkts     uint64 `json:"rx_pkts,omitempty"`
	RateBps    uint64 `json:"rate_bps,omitempty"`
	Count      int    `json:"count,omitempty"`
	Aggregated bool   `json:"aggregated,omitempty"`
}

type aggKey struct {
	src, dst string
	proto    uint8
	dport    uint16
	app      string
}

// Agent turns conntrack events and dumps into per-pod metrics and flow log lines.
type Agent struct {
	cfg   Config
	kube  *KubeCache
	res   *Resolver
	dns   *dnsCache
	cls   *Classifier
	m     *Metrics
	out   io.Writer
	enc   *json.Encoder
	flows map[uint32]*flow
	gen   uint64
	agg   map[aggKey]*logLine

	// closed remembers flows closed by a dump reconcile, so the DESTROY event that is still in flight for
	// them is not counted a second time.
	closed map[uint32]closedFlow

	started    time.Time
	lastActive time.Time

	// ts is set for the tailnet agent (podflow -ts) that runs inside a Tailscale pod's network namespace.
	ts *tsMode
}

// tsMode makes an Agent attribute forwarded tailnet traffic to the devices that sent it. It only tracks
// flows whose original source is a tailnet client address (never the proxy pod's own traffic, which the
// core agent already covers), and exports podflow_tailnet_* instead of the per-pod series.
type tsMode struct{ tn *TailnetMap }

func (t *tsMode) relevant(src netip.Addr, res *Resolver) bool {
	return cgnat.Contains(src) && !res.isLocalIP(src) && !t.tn.isSelf(src)
}

type closedFlow struct {
	orig Tuple
	at   time.Time
}

func newAgent(cfg Config, kube *KubeCache, res *Resolver, dns *dnsCache, cls *Classifier, m *Metrics, out io.Writer) *Agent {
	a := &Agent{cfg: cfg, kube: kube, res: res, dns: dns, cls: cls, m: m, out: out,
		flows: map[uint32]*flow{}, agg: map[aggKey]*logLine{}, closed: map[uint32]closedFlow{}, started: time.Now(), lastActive: time.Now()}
	a.enc = json.NewEncoder(out)
	a.enc.SetEscapeHTML(false)
	return a
}

func declareMetrics(m *Metrics) {
	m.declare("podflow_bytes_total", "counter", "Bytes sent (tx) and received (rx) by a local pod or this node, by application and category.", true)
	m.declare("podflow_flows_total", "counter", "Closed flows of a local pod or this node.", true)
	m.declare("podflow_peer_bytes_total", "counter", "Bytes between a local workload and its peer, at workload level.", true)
	m.declare("podflow_tailnet_bytes_total", "counter", "Bytes sent (tx) and received (rx) by a tailnet device through an exit node or subnet router, by application and category.", true)
	m.declare("podflow_tailnet_flows_total", "counter", "Closed flows of a tailnet device through an exit node or subnet router.", true)
	m.declare("podflow_tailnet_devices", "gauge", "Tailnet devices known to a Tailscale pod.", false)
	m.declare("podflow_flows_without_counters_total", "counter", "Flows that predate byte accounting and carry no counters.", false)
	m.declare("podflow_conntrack_events_total", "counter", "Conntrack events received, by type.", false)
	m.declare("podflow_conntrack_overflows_total", "counter", "Times the kernel dropped conntrack events (recovered by the next dump).", false)
	m.declare("podflow_dump_entries", "gauge", "Entries in the last conntrack dump.", false)
	m.declare("podflow_dump_duration_seconds", "gauge", "Duration of the last conntrack dump.", false)
	m.declare("podflow_flow_table_entries", "gauge", "Flows currently tracked.", false)
	m.declare("podflow_dns_cache_entries", "gauge", "IP to hostname entries learned from DNS responses.", false)
	m.declare("podflow_dns_answers_total", "counter", "DNS A records learned.", false)
	m.declare("podflow_unresolved_endpoints_total", "counter", "Private addresses nothing in the cluster claims.", false)
	m.declare("podflow_log_lines_total", "counter", "Flow log lines written, by event.", false)
	m.declare("podflow_kube_objects", "gauge", "Objects in the kube cache, by kind.", false)
	m.declare("podflow_geoip_loaded", "gauge", "1 when the GeoLite2 database is loaded.", false)
	m.declare("podflow_process_resident_memory_bytes", "gauge", "Resident set size of the agent.", false)
	m.declare("podflow_go_heap_alloc_bytes", "gauge", "Go heap in use.", false)
}

// ---- flow construction ----

func (a *Agent) newFlow(e CTEntry, now time.Time) *flow {
	realDst, dport := e.Orig.Dst, e.Orig.DPort
	if e.Reply.Src.IsValid() {
		realDst, dport = e.Reply.Src, e.Reply.SPort
	}
	f := &flow{id: e.ID, orig: e.Orig, reply: e.Reply, created: now, lastChange: now, start: now}
	if e.Start > 0 {
		f.start = time.Unix(0, int64(e.Start))
	}
	f.src = a.res.resolve(e.Orig.Src, e.Orig.SPort, now)
	f.dst = a.res.resolve(realDst, dport, now)
	if e.Orig.Dst != realDst {
		if s, ok := a.kube.service(e.Orig.Dst); ok {
			f.via = s.NS + "/" + s.Name
		}
	}
	f.overlay = e.Orig.Proto == protoUDP && dport == 8472 && f.src.Kind == "node" && f.dst.Kind == "node"

	counted := func(e *Endpoint) bool { return a.ts == nil && e.Local && (e.Kind == "pod" || e.Kind == "node") }
	peer := func(e *Endpoint) (string, string, string, string) {
		pc := ""
		if e.Kind == "external" {
			pc = e.Country
		}
		return e.Kind, e.NS, e.Workload, pc
	}
	if counted(&f.src) {
		k, ns, w, c := peer(&f.dst)
		f.ends = append(f.ends, acctEnd{ns: f.src.NS, name: f.src.Name, workload: f.src.Workload, txIsOrig: true, peerKind: k, peerNS: ns, peerWorkload: w, peerCountry: c})
	}
	if counted(&f.dst) {
		k, ns, w, c := peer(&f.src)
		f.ends = append(f.ends, acctEnd{ns: f.dst.NS, name: f.dst.Name, workload: f.dst.Workload, txIsOrig: false, peerKind: k, peerNS: ns, peerWorkload: w, peerCountry: c})
	}
	a.classify(f, now)
	return f
}

// classify (re)computes the application and category. Until a specific rule matches it is retried a
// few times because the DNS answer naming the destination may arrive after the flow starts.
func (a *Agent) classify(f *flow, now time.Time) {
	if f.specific && f.app != "TLS" && f.app != "QUIC" && f.app != "HTTP" {
		return
	}
	if f.classTries >= 3 && f.app != "" {
		return
	}
	f.classTries++
	if f.dst.Kind == "external" && f.dst.Host == "" {
		f.dst.Host = a.dns.lookup(f.dst.IP, now)
	}
	app, cat, spec := a.cls.classify(&FlowFacts{
		Proto: f.orig.Proto, DPort: f.dst.Port, DstHost: f.dst.Host, DstOrg: f.dst.Org,
		DstKind: f.dst.Kind, SrcNS: f.src.NS, DstNS: f.dst.NS,
	})
	f.app, f.category, f.specific = app, cat, spec
}

// ---- accounting ----

// update folds new cumulative counters into the flow and its pods' metrics.
func (a *Agent) update(f *flow, e CTEntry, now time.Time) {
	if !e.HasCounters {
		return
	}
	f.hasCounters = true
	dO, dR := delta(e.OBytes, f.oB), delta(e.RBytes, f.rB)
	f.oP, f.rP = e.OPkts, e.RPkts
	f.oB, f.rB = e.OBytes, e.RBytes
	if dO+dR == 0 {
		return
	}
	f.lastChange = now
	a.classify(f, now)
	if a.ts != nil {
		exit := a.ts.tn.exitNode()
		a.m.add("podflow_tailnet_bytes_total", lbl("device", f.src.Name, "exit_node", exit, "direction", "tx", "application", f.app, "category", f.category), float64(dO), now)
		a.m.add("podflow_tailnet_bytes_total", lbl("device", f.src.Name, "exit_node", exit, "direction", "rx", "application", f.app, "category", f.category), float64(dR), now)
		return
	}
	for _, end := range f.ends {
		tx, rx := dO, dR
		if !end.txIsOrig {
			tx, rx = dR, dO
		}
		a.m.add("podflow_bytes_total", lbl("ns", end.ns, "pod_name", end.name, "workload", end.workload, "direction", "tx", "application", f.app, "category", f.category), float64(tx), now)
		a.m.add("podflow_bytes_total", lbl("ns", end.ns, "pod_name", end.name, "workload", end.workload, "direction", "rx", "application", f.app, "category", f.category), float64(rx), now)
		a.m.add("podflow_peer_bytes_total", lbl("ns", end.ns, "workload", end.workload, "direction", "tx", "peer_kind", end.peerKind, "peer_ns", end.peerNS, "peer_workload", end.peerWorkload, "peer_country", end.peerCountry), float64(tx), now)
		a.m.add("podflow_peer_bytes_total", lbl("ns", end.ns, "workload", end.workload, "direction", "rx", "peer_kind", end.peerKind, "peer_ns", end.peerNS, "peer_workload", end.peerWorkload, "peer_country", end.peerCountry), float64(rx), now)
	}
}

// delta tolerates counter resets (a reused conntrack id) by treating the new value as all new traffic.
func delta(cur, prev uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return cur
}

// ---- logging decisions ----

// shouldLog: every flow is logged exactly once cluster-wide, by the node that hosts its source. A flow
// whose source is not a cluster endpoint (an outside client) is logged by the node hosting the destination.
func (a *Agent) shouldLog(f *flow) bool {
	if a.ts != nil {
		return f.src.Kind == "tailnet"
	}
	if f.overlay && !a.cfg.LogOverlay {
		return false
	}
	if f.src.Local && (f.src.Kind == "pod" || f.src.Kind == "node") {
		return true
	}
	return !f.src.clusterEndpoint() && f.dst.Local
}

func (a *Agent) isShort(f *flow) bool {
	if f.orig.Proto == protoICMP || (f.dst.Port == 53 && f.orig.Proto == protoUDP) {
		return true
	}
	return f.oB+f.rB < a.cfg.ShortBytes
}

func toLogEnd(e *Endpoint, withPort bool) logEnd {
	l := logEnd{Kind: e.Kind, NS: e.NS, Name: e.Name, Workload: e.Workload, IP: e.IP.String(), Host: e.Host, Country: e.Country, Org: e.Org, Owner: e.Owner}
	if withPort {
		l.Port = e.Port
	}
	return l
}

func (a *Agent) line(f *flow, event string, now time.Time) logLine {
	return logLine{
		TS: now.UTC().Format("2006-01-02T15:04:05.000Z"), Event: event, Node: a.cfg.Node, Proto: protoName(f.orig.Proto),
		Src: toLogEnd(&f.src, true), Dst: toLogEnd(&f.dst, true), Via: f.via, App: f.app, Category: f.category,
		ExitNode: a.exitNode(),
	}
}

func (a *Agent) exitNode() string {
	if a.ts == nil {
		return ""
	}
	return a.ts.tn.exitNode()
}

func (a *Agent) emit(l *logLine) {
	if err := a.enc.Encode(l); err != nil {
		logf("write flow line: %v", err)
	}
	a.m.add("podflow_log_lines_total", lbl("event", l.Event), 1, time.Now())
}

// ---- lifecycle ----

func (a *Agent) closeFlow(f *flow, final *CTEntry, now time.Time) {
	if final != nil {
		a.update(f, *final, now)
	}
	delete(a.flows, f.id)
	a.closed[f.id] = closedFlow{orig: f.orig, at: now}
	if !f.hasCounters {
		a.m.add("podflow_flows_without_counters_total", "", 1, now)
		return
	}
	a.classify(f, now)
	if a.ts != nil {
		a.m.add("podflow_tailnet_flows_total", lbl("device", f.src.Name, "exit_node", a.ts.tn.exitNode(), "application", f.app, "category", f.category), 1, now)
	}
	for _, end := range f.ends {
		a.m.add("podflow_flows_total", lbl("ns", end.ns, "pod_name", end.name, "workload", end.workload, "application", f.app, "category", f.category), 1, now)
	}
	if !a.shouldLog(f) {
		return
	}
	l := a.line(f, "close", now)
	l.DurationMS = f.lastChange.Sub(f.start).Milliseconds()
	l.TxBytes, l.RxBytes, l.TxPkts, l.RxPkts = f.oB, f.rB, f.oP, f.rP
	if !a.isShort(f) {
		l.Count = 1
		a.emit(&l)
		return
	}
	// Short flows (DNS lookups, health probes) are folded into one line per source, destination, port
	// and application per window so they do not dominate the log volume.
	k := aggKey{src: f.src.key(), dst: f.dst.key(), proto: f.orig.Proto, dport: f.dst.Port, app: f.app}
	if g := a.agg[k]; g != nil {
		g.Count++
		g.TxBytes += l.TxBytes
		g.RxBytes += l.RxBytes
		g.TxPkts += l.TxPkts
		g.RxPkts += l.RxPkts
		g.DurationMS += l.DurationMS
		return
	}
	l.Src.Port, l.Count, l.Aggregated = 0, 1, true
	a.agg[k] = &l
}

// flushAggregates writes the aggregated short-flow lines of the finished window.
func (a *Agent) flushAggregates(now time.Time) {
	for k, l := range a.agg {
		l.TS = now.UTC().Format("2006-01-02T15:04:05.000Z")
		a.emit(l)
		delete(a.agg, k)
	}
}

// emitActive writes one line per flow that moved at least MinActive bytes since the last tick.
func (a *Agent) emitActive(now time.Time) {
	interval := now.Sub(a.lastActive)
	a.lastActive = now
	secs := interval.Seconds()
	if secs < 1 {
		secs = 1
	}
	for _, f := range a.flows {
		dO, dR := delta(f.oB, f.actO), delta(f.rB, f.actR)
		f.actO, f.actR = f.oB, f.rB
		if !f.hasCounters || dO+dR < a.cfg.MinActive || !a.shouldLog(f) {
			continue
		}
		l := a.line(f, "active", now)
		l.IntervalS = int(secs + 0.5)
		l.TxBytes, l.RxBytes = dO, dR
		l.RateBps = uint64(float64(dO+dR) * 8 / secs)
		l.DurationMS = f.lastChange.Sub(f.start).Milliseconds()
		a.emit(&l)
	}
}

// event handles one conntrack NEW or DESTROY event.
func (a *Agent) event(ev CTEvent, now time.Time) {
	e := ev.Entry
	if !e.Orig.Src.IsValid() || (a.ts != nil && !a.ts.relevant(e.Orig.Src, a.res)) {
		return
	}
	f := a.flows[e.ID]
	if f != nil && f.orig != e.Orig {
		// The id was reused: the previous flow ended without us seeing it.
		a.closeFlow(f, nil, now)
		f = nil
	}
	if ev.Destroy {
		a.m.add("podflow_conntrack_events_total", lbl("type", "destroy"), 1, now)
		if f == nil {
			if c, ok := a.closed[e.ID]; ok && c.orig == e.Orig {
				return // already closed by a dump reconcile
			}
			f = a.newFlow(e, now)
			a.flows[f.id] = f
		}
		a.closeFlow(f, &e, now)
		return
	}
	a.m.add("podflow_conntrack_events_total", lbl("type", "new"), 1, now)
	if f == nil {
		a.flows[e.ID] = a.newFlow(e, now)
	}
}

// dump reconciles the flow table with the kernel's: it is the source of truth for byte counts (events
// alone lose data when the socket overflows) and closes flows whose DESTROY event was missed.
func (a *Agent) dump(now time.Time) {
	started := time.Now()
	entries, err := dumpConntrack()
	if err != nil {
		logf("conntrack dump: %v", err)
		if len(entries) == 0 {
			return
		}
	}
	a.reconcile(entries, now, err == nil)
	a.m.set("podflow_dump_entries", "", float64(len(entries)), now)
	a.m.set("podflow_dump_duration_seconds", "", time.Since(started).Seconds(), now)
}

// dumpEntries is dump without the netlink read (used by tests).
func (a *Agent) dumpEntries(entries []CTEntry, now time.Time) { a.reconcile(entries, now, true) }

func (a *Agent) reconcile(entries []CTEntry, now time.Time, complete bool) {
	a.gen++
	for _, e := range entries {
		if !e.Orig.Src.IsValid() || (a.ts != nil && !a.ts.relevant(e.Orig.Src, a.res)) {
			continue
		}
		f := a.flows[e.ID]
		if f != nil && f.orig != e.Orig {
			a.closeFlow(f, nil, now)
			f = nil
		}
		if f == nil {
			f = a.newFlow(e, now)
			a.flows[e.ID] = f
			if a.gen == 1 || (e.Start > 0 && time.Unix(0, int64(e.Start)).Before(a.started)) {
				// The flow was already running before the agent started: its counters hold history this
				// agent never saw, so use them as the baseline instead of counting them as new traffic.
				f.hasCounters = e.HasCounters
				f.oB, f.rB, f.oP, f.rP = e.OBytes, e.RBytes, e.OPkts, e.RPkts
				f.actO, f.actR = e.OBytes, e.RBytes
				f.seenGen = a.gen
				continue
			}
		}
		f.seenGen = a.gen
		a.update(f, e, now)
	}
	if complete {
		for _, f := range a.flows {
			// Everything is processed on one goroutine, so a flow absent from a complete dump has ended and
			// its DESTROY event was lost or is still queued (see the closed guard).
			if f.seenGen != a.gen {
				a.closeFlow(f, nil, now)
			}
		}
	}
}

// pruneClosed forgets closed-flow markers older than a minute.
func (a *Agent) pruneClosed(now time.Time) {
	for id, c := range a.closed {
		if now.Sub(c.at) > time.Minute {
			delete(a.closed, id)
		}
	}
}
