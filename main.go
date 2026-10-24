//go:build linux

// podflow records per-pod network flows from the node's conntrack table: Prometheus metrics for rates
// and totals, and JSON flow lines on stdout for Loki. See
// kubernetes/resources/applications/monitoring/PODFLOW-PLAN.md.
package main

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getDuration(key string, def time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		logf("ignoring %s=%q: %v", key, v, err)
		return def
	}
	return d
}

func getUint(key string, def uint64) uint64 {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		logf("ignoring %s=%q: %v", key, v, err)
		return def
	}
	return n
}

func loadConfig() Config {
	return Config{
		Node:        os.Getenv("NODE_NAME"),
		BindIP:      getenv("NODE_IP", "0.0.0.0"),
		Port:        getenv("METRICS_PORT", "9477"),
		DumpEvery:   getDuration("DUMP_INTERVAL", 30*time.Second),
		ActiveEvery: getDuration("ACTIVE_INTERVAL", 60*time.Second),
		AggWindow:   getDuration("AGG_WINDOW", 60*time.Second),
		ShortBytes:  getUint("SHORT_BYTES", 1024),
		MinActive:   getUint("MIN_ACTIVE_BYTES", 1024),
		LogOverlay:  getenv("LOG_OVERLAY", "false") == "true",
		Tailnet:     getenv("TAILNET", "false") == "true",
		GeoDir:      getenv("GEOIP_DIR", "/geoip"),
		RulesFile:   os.Getenv("RULES_FILE"),
		Fixtures:    os.Getenv("PODFLOW_KUBE_FIXTURES"),
	}
}

// residentBytes reads the agent's RSS from /proc/self/statm.
func residentBytes() float64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0
	}
	pages, _ := strconv.ParseFloat(f[1], 64)
	return pages * float64(os.Getpagesize())
}

// initSysctls turns on conntrack byte/packet accounting and timestamps. Both are off by default; without
// them conntrack carries no byte counts or start times. Run as a privileged init container (-init).
func initSysctls() error {
	for _, name := range []string{"nf_conntrack_acct", "nf_conntrack_timestamp"} {
		if err := os.WriteFile("/proc/sys/net/netfilter/"+name, []byte("1"), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func accountingEnabled() bool {
	b, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_acct")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-init" {
		if err := initSysctls(); err != nil {
			logf("init: %v", err)
			os.Exit(1)
		}
		logf("conntrack accounting and timestamps enabled")
		return
	}
	cfg := loadConfig()
	if cfg.Node == "" {
		logf("NODE_NAME is required")
		os.Exit(2)
	}

	m := newMetrics()
	declareMetrics(m)

	kube := newKubeCache()
	if err := kube.start(cfg.Fixtures); err != nil {
		logf("kube cache: %v", err)
		os.Exit(1)
	}
	dns := newDNSCache(20000)
	if _, err := sniffDNS(dns); err != nil {
		logf("dns sniffer disabled: %v", err)
	}
	geo := newGeoIP(cfg.GeoDir)
	res := newResolver(cfg.Node, kube, dns, geo)
	cls, err := newClassifier(cfg.RulesFile)
	if err != nil {
		logf("rules: %v", err)
		os.Exit(1)
	}

	out := newLineWriter(os.Stdout)
	agent := newAgent(cfg, kube, res, dns, cls, m, out)
	if cfg.Tailnet {
		go (&tsManager{cfg: cfg, kube: kube, dns: dns, geo: geo, cls: cls, m: m, out: out, workers: map[string]*tsWorker{}}).loop()
		logf("tailnet attribution on: following Tailscale proxy pods on this node")
	}

	if err := serveMetrics(cfg.BindIP+":"+cfg.Port, m); err != nil {
		logf("metrics listener: %v", err)
		os.Exit(1)
	}
	lis, err := newCTListener()
	if err != nil {
		logf("conntrack events (needs NET_ADMIN in the host network namespace): %v", err)
		os.Exit(1)
	}
	events := make(chan CTEvent, 8192)
	lost := make(chan struct{}, 1)
	go lis.run(events, lost)

	if !accountingEnabled() {
		logf("warning: net.netfilter.nf_conntrack_acct is 0, flows will carry no byte counts (run the -init container)")
	}
	pods, svcs, nodes := kube.counts()
	cu, au := geo.available()
	logf("started on %s: %d pods, %d services, %d nodes; geoip country=%t asn=%t; dump every %s", cfg.Node, pods, svcs, nodes, cu, au, cfg.DumpEvery)

	now := time.Now()
	agent.dump(now)
	lastDump, lastAgg, lastHK, lastGeo, lastLocal, lastPrune := now, now, now, now, now, now
	needDump := false
	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	drain := func() {
		for i := 0; i < 200000; i++ {
			select {
			case ev := <-events:
				agent.event(ev, time.Now())
			default:
				return
			}
		}
	}

	for {
		select {
		case ev := <-events:
			agent.event(ev, time.Now())
		case <-lost:
			needDump = true
		case now := <-tick.C:
			drain()
			if needDump || now.Sub(lastDump) >= cfg.DumpEvery {
				agent.dump(now)
				lastDump, needDump = now, false
			}
			if now.Sub(lastAgg) >= cfg.AggWindow {
				agent.flushAggregates(now)
				agent.pruneClosed(now)
				lastAgg = now
			}
			if now.Sub(agent.lastActive) >= cfg.ActiveEvery {
				agent.emitActive(now)
			}
			if now.Sub(lastLocal) >= time.Minute {
				res.refreshLocalIPs()
				lastLocal = now
			}
			if now.Sub(lastGeo) >= 10*time.Minute {
				geo.reload()
				lastGeo = now
			}
			if now.Sub(lastPrune) >= 10*time.Minute {
				m.prune(now.Add(-3 * time.Hour))
				lastPrune = now
			}
			if now.Sub(lastHK) >= 10*time.Second {
				gauges(m, agent, lis, kube, dns, geo, res, now)
				lastHK = now
			}
			if err := out.Flush(); err != nil {
				logf("flush stdout: %v", err)
			}
		}
	}
}

func gauges(m *Metrics, a *Agent, lis *ctListener, kube *KubeCache, dns *dnsCache, geo *GeoIP, res *Resolver, now time.Time) {
	m.set("podflow_flow_table_entries", "", float64(len(a.flows)), now)
	entries, answers := dns.size()
	m.set("podflow_dns_cache_entries", "", float64(entries), now)
	m.set("podflow_dns_answers_total", "", float64(answers), now)
	m.set("podflow_conntrack_overflows_total", "", float64(lis.overflows.Load()), now)
	m.set("podflow_unresolved_endpoints_total", "", float64(res.unknown.Load()), now)
	pods, svcs, nodes := kube.counts()
	m.set("podflow_kube_objects", lbl("kind", "pod"), float64(pods), now)
	m.set("podflow_kube_objects", lbl("kind", "service"), float64(svcs), now)
	m.set("podflow_kube_objects", lbl("kind", "node"), float64(nodes), now)
	c, as := geo.available()
	b2f := func(b bool) float64 {
		if b {
			return 1
		}
		return 0
	}
	m.set("podflow_geoip_loaded", lbl("db", "country"), b2f(c), now)
	m.set("podflow_geoip_loaded", lbl("db", "asn"), b2f(as), now)
	m.set("podflow_process_resident_memory_bytes", "", residentBytes(), now)
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	m.set("podflow_go_heap_alloc_bytes", "", float64(ms.HeapAlloc), now)
}
