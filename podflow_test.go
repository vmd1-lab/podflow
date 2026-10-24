package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- netlink helpers ----

func nlattr(typ uint16, val []byte) []byte {
	l := 4 + len(val)
	b := make([]byte, (l+3)&^3)
	nativeEndian.PutUint16(b[0:2], uint16(l))
	nativeEndian.PutUint16(b[2:4], typ)
	copy(b[4:], val)
	return b
}

func be32(v uint32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, v); return b }
func be64(v uint64) []byte { b := make([]byte, 8); binary.BigEndian.PutUint64(b, v); return b }
func be16(v uint16) []byte { b := make([]byte, 2); binary.BigEndian.PutUint16(b, v); return b }

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func tupleAttr(typ uint16, t Tuple) []byte {
	ip := cat(nlattr(ctaIPv4Src, t.Src.AsSlice()), nlattr(ctaIPv4Dst, t.Dst.AsSlice()))
	proto := cat(nlattr(ctaProtoNum, []byte{t.Proto}), nlattr(ctaProtoSPort, be16(t.SPort)), nlattr(ctaProtoDPort, be16(t.DPort)))
	return nlattr(typ|0x8000, cat(nlattr(ctaTupleIP|0x8000, ip), nlattr(ctaTupleProto|0x8000, proto)))
}

func ctMessage(typ, flags uint16, attrs []byte) []byte {
	l := 20 + len(attrs)
	b := make([]byte, l)
	nativeEndian.PutUint32(b[0:4], uint32(l))
	nativeEndian.PutUint16(b[4:6], 1<<8|typ)
	nativeEndian.PutUint16(b[6:8], flags)
	b[16] = 2 // AF_INET
	copy(b[20:], attrs)
	return b
}

func entry(id uint32, orig, reply Tuple, ob, rb uint64) []byte {
	return ctMessage(ctDelete, 0, cat(
		tupleAttr(ctaTupleOrig, orig), tupleAttr(ctaTupleReply, reply),
		nlattr(ctaStatus, be32(0x6)), nlattr(ctaID, be32(id)),
		nlattr(ctaCountersOrig|0x8000, cat(nlattr(ctaCountersPackets, be64(3)), nlattr(ctaCountersBytes, be64(ob)))),
		nlattr(ctaCountersRepl|0x8000, cat(nlattr(ctaCountersPackets, be64(2)), nlattr(ctaCountersBytes, be64(rb)))),
		nlattr(ctaTimestamp|0x8000, cat(nlattr(ctaTimestampStart, be64(1_000_000_000)), nlattr(ctaTimestampStop, be64(3_000_000_000)))),
	))
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestParseCT(t *testing.T) {
	orig := Tuple{Proto: protoTCP, Src: addr("10.42.2.40"), Dst: addr("10.43.0.5"), SPort: 41312, DPort: 80}
	reply := Tuple{Proto: protoTCP, Src: addr("10.42.5.9"), Dst: addr("10.42.2.40"), SPort: 8000, DPort: 41312}
	var got []CTEntry
	nlMessages(entry(77, orig, reply, 4800, 9970), func(typ, flags uint16, family byte, attrs []byte) bool {
		if typ>>8 != 1 || typ&0xff != ctDelete || family != 2 {
			t.Fatalf("header: typ=%#x family=%d", typ, family)
		}
		got = append(got, parseCT(attrs))
		return true
	})
	if len(got) != 1 {
		t.Fatalf("got %d entries", len(got))
	}
	e := got[0]
	if e.ID != 77 || e.Orig != orig || e.Reply != reply || e.OBytes != 4800 || e.RBytes != 9970 || !e.HasCounters || e.OPkts != 3 || e.RPkts != 2 {
		t.Fatalf("decoded wrong: %+v", e)
	}
	if e.Start != 1_000_000_000 || e.Stop != 3_000_000_000 {
		t.Fatalf("timestamps: %+v", e)
	}
}

func TestNLMessagesSplitsDatagram(t *testing.T) {
	o := Tuple{Proto: protoUDP, Src: addr("10.42.0.2"), Dst: addr("10.43.0.10"), SPort: 5000, DPort: 53}
	r := Tuple{Proto: protoUDP, Src: addr("10.42.0.9"), Dst: addr("10.42.0.2"), SPort: 53, DPort: 5000}
	buf := cat(entry(1, o, r, 10, 20), entry(2, o, r, 30, 40))
	n := 0
	nlMessages(buf, func(typ, flags uint16, family byte, attrs []byte) bool { n++; return true })
	if n != 2 {
		t.Fatalf("expected 2 messages, got %d", n)
	}
}

// ---- DNS ----

func dnsName(name string) []byte {
	var b []byte
	for _, l := range strings.Split(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func TestParseDNSResponseNamesAddressAfterQuestion(t *testing.T) {
	q := "s3.eu-central-003.backblazeb2.com"
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[2:4], 0x8180)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	binary.BigEndian.PutUint16(msg[6:8], 2)
	msg = append(msg, dnsName(q)...)
	msg = append(msg, 0, 1, 0, 1)
	// answer 1: CNAME (compressed owner pointing at the question), answer 2: A record owned by the target
	msg = append(msg, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60)
	cname := dnsName("cdn.example.net")
	msg = append(msg, byte(len(cname)>>8), byte(len(cname)))
	msg = append(msg, cname...)
	msg = append(msg, dnsName("cdn.example.net")...)
	msg = append(msg, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 45, 11, 36, 254)
	ans, err := parseDNSResponse(msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(ans) != 1 || ans[0].Addr != addr("45.11.36.254") || ans[0].Name != q || ans[0].TTL != 300 {
		t.Fatalf("answers: %+v", ans)
	}
}

func TestParseDNSRejectsGarbageAndErrors(t *testing.T) {
	if _, err := parseDNSResponse([]byte{1, 2, 3}); err == nil {
		t.Fatal("short message accepted")
	}
	// a pointer loop must not hang
	loop := append(make([]byte, 12), 0xc0, 12, 0, 1, 0, 1)
	binary.BigEndian.PutUint16(loop[2:4], 0x8180)
	binary.BigEndian.PutUint16(loop[4:6], 1)
	if _, err := parseDNSResponse(loop); err == nil {
		t.Fatal("pointer loop accepted")
	}
	nx := make([]byte, 12)
	binary.BigEndian.PutUint16(nx[2:4], 0x8183) // NXDOMAIN
	if a, err := parseDNSResponse(nx); a != nil || err != nil {
		t.Fatalf("nxdomain: %v %v", a, err)
	}
}

func TestDNSCacheExpiryAndCap(t *testing.T) {
	c := newDNSCache(10)
	now := time.Now()
	c.put(dnsAnswer{Name: "a.example", Addr: addr("1.1.1.1"), TTL: 60}, now)
	if c.lookup(addr("1.1.1.1"), now) != "a.example" {
		t.Fatal("miss")
	}
	if c.lookup(addr("1.1.1.1"), now.Add(time.Hour)) != "" {
		t.Fatal("entry outlived ttl + grace")
	}
	for i := 0; i < 50; i++ {
		c.put(dnsAnswer{Name: "x", Addr: netip.AddrFrom4([4]byte{9, 9, 9, byte(i)}), TTL: 60}, now)
	}
	if n, _ := c.size(); n > 10 {
		t.Fatalf("cache grew to %d past its cap", n)
	}
}

// ---- classification ----

func TestClassifier(t *testing.T) {
	c, err := newClassifier("")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		f        FlowFacts
		app, cat string
	}{
		{FlowFacts{Proto: protoUDP, DPort: 8472}, "Flannel", "Overlay"},
		{FlowFacts{Proto: protoUDP, DPort: 53}, "DNS", "DNS"},
		{FlowFacts{Proto: protoUDP, DPort: 41641}, "Tailscale", "VPN"},
		{FlowFacts{Proto: protoTCP, DPort: 443, DstHost: "s3.eu-central-003.backblazeb2.com"}, "Backblaze B2", "Storage"},
		{FlowFacts{Proto: protoTCP, DPort: 443, DstOrg: "CLOUDFLARENET"}, "Cloudflare", "Web"},
		{FlowFacts{Proto: protoTCP, DPort: 443, DstHost: "example.org"}, "TLS", "Web"},
		{FlowFacts{Proto: protoUDP, DPort: 443}, "QUIC", "Web"},
		{FlowFacts{Proto: protoTCP, DPort: 5432, DstNS: "cnpg"}, "PostgreSQL", "Database"},
		{FlowFacts{Proto: protoTCP, DPort: 9500, SrcNS: "longhorn-system"}, "Longhorn", "Storage"},
		{FlowFacts{Proto: protoICMP}, "ICMP", "Network"},
		{FlowFacts{Proto: protoTCP, DPort: 9187}, "Metrics", "Monitoring"},
		{FlowFacts{Proto: protoUDP, DPort: 1900}, "NAT traversal", "Network"},
		{FlowFacts{Proto: protoTCP, DPort: 31337}, "unclassified", "unclassified"},
	}
	for _, tc := range cases {
		app, cat, _ := c.classify(&tc.f)
		if app != tc.app || cat != tc.cat {
			t.Errorf("%+v => %s/%s, want %s/%s", tc.f, app, cat, tc.app, tc.cat)
		}
	}
}

// ---- kube cache ----

func podJSON(uid, ns, name, owner, ownerName, node, ip string, hostNet bool) json.RawMessage {
	o := map[string]any{
		"metadata": map[string]any{"uid": uid, "namespace": ns, "name": name},
		"spec":     map[string]any{"nodeName": node, "hostNetwork": hostNet},
		"status":   map[string]any{"podIP": ip},
	}
	if owner != "" {
		o["metadata"].(map[string]any)["ownerReferences"] = []map[string]string{{"kind": owner, "name": ownerName}}
	}
	b, _ := json.Marshal(o)
	return b
}

func TestWorkloadNames(t *testing.T) {
	k := newKubeCache()
	k.applyPod("ADDED", podJSON("1", "nextcloud", "nextcloud-6d9f7c8b5-abcde", "ReplicaSet", "nextcloud-6d9f7c8b5", "hades-02", "10.42.2.40", false))
	k.applyPod("ADDED", podJSON("2", "redis", "redis-0", "StatefulSet", "redis", "hades-02", "10.42.2.41", false))
	k.applyPod("ADDED", podJSON("3", "cf-ddns", "cf-ddns-updater-29345670-xyz", "Job", "cf-ddns-updater-29345670", "hades-02", "10.42.2.42", false))
	k.applyPod("ADDED", podJSON("4", "traefik", "traefik-abc", "DaemonSet", "traefik", "hades-02", "100.64.0.22", true))
	if p := k.pod(addr("10.42.2.40")); p == nil || p.Workload != "deploy/nextcloud" {
		t.Fatalf("deployment: %+v", p)
	}
	if p := k.pod(addr("10.42.2.41")); p == nil || p.Workload != "sts/redis" {
		t.Fatalf("statefulset: %+v", p)
	}
	if p := k.pod(addr("10.42.2.42")); p == nil || p.Workload != "cronjob/cf-ddns-updater" {
		t.Fatalf("cronjob: %+v", p)
	}
	if k.pod(addr("100.64.0.22")) != nil {
		t.Fatal("host-network pod must not be indexed by IP (it shares the node address)")
	}
	k.applyPod("DELETED", podJSON("1", "nextcloud", "nextcloud-6d9f7c8b5-abcde", "ReplicaSet", "nextcloud-6d9f7c8b5", "hades-02", "10.42.2.40", false))
	if k.pod(addr("10.42.2.40")) != nil {
		t.Fatal("deleted pod still indexed")
	}
}

func TestNodeAndServiceIdentity(t *testing.T) {
	k := newKubeCache()
	k.applyNode("ADDED", json.RawMessage(`{"metadata":{"name":"zeus-02","annotations":{"flannel.alpha.coreos.com/public-ip":"100.64.0.21"}},
		"spec":{"podCIDR":"10.42.5.0/24"},"status":{"addresses":[{"type":"InternalIP","address":"100.64.0.21"},{"type":"ExternalIP","address":"79.72.94.88"}]}}`))
	k.applyService("ADDED", json.RawMessage(`{"metadata":{"uid":"s1","namespace":"redis","name":"redis-master"},"spec":{"clusterIP":"10.43.1.1","clusterIPs":["10.43.1.1"]},"status":{"loadBalancer":{"ingress":[{"ip":"192.168.12.221"}]}}}`))
	for _, ip := range []string{"100.64.0.21", "79.72.94.88", "10.42.5.0", "10.42.5.1"} {
		if n, ok := k.node(addr(ip)); !ok || n != "zeus-02" {
			t.Errorf("node %s => %q %v", ip, n, ok)
		}
	}
	for _, ip := range []string{"10.43.1.1", "192.168.12.221"} {
		if s, ok := k.service(addr(ip)); !ok || s.Name != "redis-master" {
			t.Errorf("service %s => %+v %v", ip, s, ok)
		}
	}
}

// ---- flow engine ----

type harness struct {
	a   *Agent
	out *bytes.Buffer
	m   *Metrics
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	k := newKubeCache()
	k.applyNode("ADDED", json.RawMessage(`{"metadata":{"name":"hades-02"},"spec":{"podCIDR":"10.42.2.0/24"},"status":{"addresses":[{"type":"InternalIP","address":"100.64.0.22"}]}}`))
	k.applyNode("ADDED", json.RawMessage(`{"metadata":{"name":"zeus-02"},"spec":{"podCIDR":"10.42.5.0/24"},"status":{"addresses":[{"type":"InternalIP","address":"100.64.0.21"}]}}`))
	k.applyPod("ADDED", podJSON("1", "nextcloud", "nextcloud-6d9f7c8b5-abcde", "ReplicaSet", "nextcloud-6d9f7c8b5", "hades-02", "10.42.2.40", false))
	k.applyPod("ADDED", podJSON("2", "cnpg", "pg-cluster-1", "StatefulSet", "pg-cluster", "hades-02", "10.42.2.50", false))
	k.applyPod("ADDED", podJSON("3", "authelia", "authelia-1", "ReplicaSet", "authelia-6d9f7c8b5", "zeus-02", "10.42.5.9", false))
	k.applyService("ADDED", json.RawMessage(`{"metadata":{"uid":"s","namespace":"cnpg","name":"pg-cluster-rw"},"spec":{"clusterIP":"10.43.7.7"}}`))
	dns := newDNSCache(100)
	geo := &GeoIP{mtimes: map[string]time.Time{}, cache: map[netip.Addr]geoRes{}}
	res := &Resolver{node: "hades-02", kube: k, dns: dns, geo: geo}
	empty := map[netip.Addr]struct{}{}
	res.localIPs.Store(&empty)
	cls, _ := newClassifier("")
	m := newMetrics()
	declareMetrics(m)
	out := &bytes.Buffer{}
	cfg := Config{Node: "hades-02", ShortBytes: 1024, MinActive: 1024}
	a := newAgent(cfg, k, res, dns, cls, m, out)
	return &harness{a: a, out: out, m: m}
}

func (h *harness) lines(t *testing.T) []logLine {
	t.Helper()
	var ls []logLine
	for _, raw := range strings.Split(strings.TrimSpace(h.out.String()), "\n") {
		if raw == "" {
			continue
		}
		var l logLine
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			t.Fatalf("bad line %q: %v", raw, err)
		}
		ls = append(ls, l)
	}
	return ls
}

func (h *harness) metric(name string) string {
	var b bytes.Buffer
	h.m.render(&b)
	var hits []string
	for _, l := range strings.Split(b.String(), "\n") {
		if strings.HasPrefix(l, name+"{") || strings.HasPrefix(l, name+" ") {
			hits = append(hits, l)
		}
	}
	return strings.Join(hits, "\n")
}

func destroy(id uint32, o, r Tuple, ob, rb uint64) CTEvent {
	return CTEvent{Destroy: true, Entry: CTEntry{ID: id, Orig: o, Reply: r, HasCounters: true, OBytes: ob, RBytes: rb, OPkts: 5, RPkts: 4, Start: uint64(time.Now().Add(-3 * time.Second).UnixNano())}}
}

func TestPodToServiceFlowIsAttributedOnBothSides(t *testing.T) {
	h := newHarness(t)
	// nextcloud (local) -> pg-cluster-rw Service -> pg-cluster-1 pod (local)
	o := Tuple{Proto: protoTCP, Src: addr("10.42.2.40"), Dst: addr("10.43.7.7"), SPort: 40000, DPort: 5432}
	r := Tuple{Proto: protoTCP, Src: addr("10.42.2.50"), Dst: addr("10.42.2.40"), SPort: 5432, DPort: 40000}
	h.a.event(destroy(9, o, r, 200_000, 500_000), time.Now())
	ls := h.lines(t)
	if len(ls) != 1 {
		t.Fatalf("want 1 close line, got %d: %s", len(ls), h.out.String())
	}
	l := ls[0]
	if l.Event != "close" || l.Src.Name != "nextcloud-6d9f7c8b5-abcde" || l.Dst.Name != "pg-cluster-1" || l.Via != "cnpg/pg-cluster-rw" || l.App != "PostgreSQL" || l.TxBytes != 200_000 || l.RxBytes != 500_000 {
		t.Fatalf("line: %+v", l)
	}
	got := h.metric("podflow_bytes_total")
	for _, want := range []string{
		`ns="nextcloud",pod_name="nextcloud-6d9f7c8b5-abcde",workload="deploy/nextcloud",direction="tx",application="PostgreSQL",category="Database"} 200000`,
		`ns="nextcloud",pod_name="nextcloud-6d9f7c8b5-abcde",workload="deploy/nextcloud",direction="rx",application="PostgreSQL",category="Database"} 500000`,
		`ns="cnpg",pod_name="pg-cluster-1",workload="sts/pg-cluster",direction="tx",application="PostgreSQL",category="Database"} 500000`,
		`ns="cnpg",pod_name="pg-cluster-1",workload="sts/pg-cluster",direction="rx",application="PostgreSQL",category="Database"} 200000`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

func TestCrossNodeFlowIsLoggedOnlyBySourceNode(t *testing.T) {
	h := newHarness(t)
	// authelia (zeus-02, remote) -> nextcloud (local): the source node logs it, this node only counts the local pod
	o := Tuple{Proto: protoTCP, Src: addr("10.42.5.9"), Dst: addr("10.42.2.40"), SPort: 40001, DPort: 8000}
	r := Tuple{Proto: protoTCP, Src: addr("10.42.2.40"), Dst: addr("10.42.5.9"), SPort: 8000, DPort: 40001}
	h.a.event(destroy(10, o, r, 50_000, 60_000), time.Now())
	if ls := h.lines(t); len(ls) != 0 {
		t.Fatalf("remote-sourced cluster flow must not be logged here: %+v", ls)
	}
	if got := h.metric("podflow_bytes_total"); !strings.Contains(got, `pod_name="nextcloud-6d9f7c8b5-abcde"`) || strings.Contains(got, "authelia") {
		t.Fatalf("only the local pod is counted:\n%s", got)
	}
}

func TestExternalClientIsLoggedByDestinationNode(t *testing.T) {
	h := newHarness(t)
	o := Tuple{Proto: protoTCP, Src: addr("203.0.113.7"), Dst: addr("10.42.2.40"), SPort: 50000, DPort: 8000}
	r := Tuple{Proto: protoTCP, Src: addr("10.42.2.40"), Dst: addr("203.0.113.7"), SPort: 8000, DPort: 50000}
	h.a.event(destroy(11, o, r, 5_000, 90_000), time.Now())
	ls := h.lines(t)
	if len(ls) != 1 || ls[0].Src.Kind != "external" || ls[0].Dst.Name != "nextcloud-6d9f7c8b5-abcde" {
		t.Fatalf("lines: %+v", ls)
	}
}

func TestShortFlowsAreAggregatedAndOverlayIsNotLogged(t *testing.T) {
	h := newHarness(t)
	dnsDst := addr("10.42.0.5")
	for i := 0; i < 5; i++ {
		o := Tuple{Proto: protoUDP, Src: addr("10.42.2.40"), Dst: addr("10.43.0.10"), SPort: uint16(30000 + i), DPort: 53}
		r := Tuple{Proto: protoUDP, Src: dnsDst, Dst: addr("10.42.2.40"), SPort: 53, DPort: uint16(30000 + i)}
		h.a.event(destroy(uint32(100+i), o, r, 70, 180), time.Now())
	}
	vx := Tuple{Proto: protoUDP, Src: addr("100.64.0.22"), Dst: addr("100.64.0.21"), SPort: 4444, DPort: 8472}
	vr := Tuple{Proto: protoUDP, Src: addr("100.64.0.21"), Dst: addr("100.64.0.22"), SPort: 8472, DPort: 4444}
	h.a.res.localIPs.Store(&map[netip.Addr]struct{}{addr("100.64.0.22"): {}})
	h.a.event(destroy(200, vx, vr, 9_000_000, 9_000_000), time.Now())

	if n := len(h.lines(t)); n != 0 {
		t.Fatalf("short flows must wait for the window, got %d lines", n)
	}
	h.a.flushAggregates(time.Now())
	ls := h.lines(t)
	if len(ls) != 1 || ls[0].Count != 5 || !ls[0].Aggregated || ls[0].App != "DNS" || ls[0].TxBytes != 350 {
		t.Fatalf("aggregate: %+v", ls)
	}
	if got := h.metric("podflow_bytes_total"); !strings.Contains(got, `application="Flannel",category="Overlay"`) {
		t.Fatalf("overlay traffic must still be counted:\n%s", got)
	}
}

func TestDumpedDeltasAndActiveLines(t *testing.T) {
	h := newHarness(t)
	o := Tuple{Proto: protoTCP, Src: addr("10.42.2.40"), Dst: addr("45.11.36.254"), SPort: 40002, DPort: 443}
	r := Tuple{Proto: protoTCP, Src: addr("45.11.36.254"), Dst: addr("10.42.2.40"), SPort: 443, DPort: 40002}
	h.a.dns.put(dnsAnswer{Name: "s3.eu-central-003.backblazeb2.com", Addr: addr("45.11.36.254"), TTL: 300}, time.Now())

	now := time.Now()
	h.a.event(CTEvent{Entry: CTEntry{ID: 12, Orig: o, Reply: r}}, now)
	f := h.a.flows[12]
	h.a.update(f, CTEntry{ID: 12, Orig: o, Reply: r, HasCounters: true, OBytes: 100_000, RBytes: 2_000_000}, now)
	h.a.update(f, CTEntry{ID: 12, Orig: o, Reply: r, HasCounters: true, OBytes: 150_000, RBytes: 2_500_000}, now)
	got := h.metric("podflow_bytes_total")
	if !strings.Contains(got, `direction="rx",application="Backblaze B2",category="Storage"} 2.5e+06`) {
		t.Fatalf("deltas must sum to the cumulative counter:\n%s", got)
	}
	h.a.lastActive = now.Add(-60 * time.Second)
	h.a.emitActive(now)
	ls := h.lines(t)
	if len(ls) != 1 || ls[0].Event != "active" || ls[0].Dst.Host != "s3.eu-central-003.backblazeb2.com" || ls[0].IntervalS != 60 || ls[0].RateBps == 0 {
		t.Fatalf("active: %+v", ls)
	}
}

func TestMissedDestroyIsClosedByDumpReconcileOnlyOnce(t *testing.T) {
	h := newHarness(t)
	o := Tuple{Proto: protoTCP, Src: addr("10.42.2.40"), Dst: addr("10.42.2.50"), SPort: 40003, DPort: 5432}
	r := Tuple{Proto: protoTCP, Src: addr("10.42.2.50"), Dst: addr("10.42.2.40"), SPort: 5432, DPort: 40003}
	now := time.Now()
	h.a.event(CTEvent{Entry: CTEntry{ID: 13, Orig: o, Reply: r}}, now.Add(-time.Minute))
	h.a.update(h.a.flows[13], CTEntry{ID: 13, Orig: o, Reply: r, HasCounters: true, OBytes: 4_000, RBytes: 8_000}, now.Add(-30*time.Second))
	h.a.closeFlow(h.a.flows[13], nil, now) // what the reconcile does for a flow missing from the dump
	h.a.event(destroy(13, o, r, 4_100, 8_200), now)
	if n := len(h.lines(t)); n != 1 {
		t.Fatalf("the late DESTROY event must not log the flow again, got %d lines", n)
	}
}

func TestFlowsRunningBeforeTheAgentStartedAreBaselined(t *testing.T) {
	h := newHarness(t)
	o := Tuple{Proto: protoTCP, Src: addr("10.42.2.40"), Dst: addr("10.42.2.50"), SPort: 40010, DPort: 5432}
	r := Tuple{Proto: protoTCP, Src: addr("10.42.2.50"), Dst: addr("10.42.2.40"), SPort: 5432, DPort: 40010}
	now := time.Now()
	// First dump after an agent restart: the flow already moved 5GB, which must not count as new traffic.
	pre := CTEntry{ID: 20, Orig: o, Reply: r, HasCounters: true, OBytes: 5 << 30, RBytes: 5 << 30, Start: uint64(now.Add(-time.Hour).UnixNano())}
	h.a.dumpEntries([]CTEntry{pre}, now)
	if got := h.metric("podflow_bytes_total"); got != "" {
		t.Fatalf("history was counted as new traffic:\n%s", got)
	}
	h.a.lastActive = now.Add(-60 * time.Second)
	h.a.emitActive(now)
	if n := len(h.lines(t)); n != 0 {
		t.Fatalf("history produced %d active lines", n)
	}
	// Later dumps count only what moved since.
	grown := pre
	grown.OBytes += 10_000
	grown.RBytes += 30_000
	h.a.dumpEntries([]CTEntry{grown}, now.Add(30*time.Second))
	got := h.metric("podflow_bytes_total")
	if !strings.Contains(got, `direction="tx",application="PostgreSQL",category="Database"} 10000`) || !strings.Contains(got, `direction="rx",application="PostgreSQL",category="Database"} 30000`) {
		t.Fatalf("only growth after the baseline counts:\n%s", got)
	}
}

// ---- tailnet mode (podflow -ts) ----

const sampleStatus = `{
  "TailscaleIPs": ["100.64.0.20", "fd7a:115c:a1e0::5d3a:4b2c"],
  "Self": {"HostName": "uk-home", "DNSName": "uk-home.tail1234.ts.net.", "TailscaleIPs": ["100.64.0.20"], "UserID": 7690067153870271, "Tags": ["tag:k8s-operator"]},
  "Peer": {
    "nodekey:a": {"HostName": "Pixel-7", "DNSName": "pixel-7.tail1234.ts.net.", "TailscaleIPs": ["100.64.0.7", "fd7a:115c:a1e0::7"], "UserID": 111},
    "nodekey:b": {"HostName": "localhost", "DNSName": "localhost-1.tail1234.ts.net.", "TailscaleIPs": ["100.64.0.8"], "UserID": 111},
    "nodekey:c": {"HostName": "zeus-02", "DNSName": "zeus-02.tail1234.ts.net.", "TailscaleIPs": ["100.64.0.21"], "UserID": 7690067153870271, "Tags": ["tag:k3s"]}
  },
  "User": {"111": {"LoginName": "vivaan@example.com", "DisplayName": "Vivaan"}, "7690067153870271": {"LoginName": "tagged-devices"}}
}`

func TestTailnetMapFromStatus(t *testing.T) {
	tn := newTailnetMap()
	if err := tn.update([]byte(sampleStatus)); err != nil {
		t.Fatal(err)
	}
	if tn.exitNode() != "uk-home" || !tn.isSelf(addr("100.64.0.20")) || tn.isSelf(addr("100.64.0.7")) {
		t.Fatalf("self: %q", tn.exitNode())
	}
	if d, ok := tn.lookup(addr("100.64.0.7")); !ok || d.Name != "pixel-7" || d.Owner != "vivaan@example.com" {
		t.Fatalf("pixel: %+v %v", d, ok)
	}
	if d, _ := tn.lookup(addr("100.64.0.8")); d.Name != "localhost-1" {
		t.Fatalf("a duplicate host name must use the unique MagicDNS label, got %q", d.Name)
	}
	if d, _ := tn.lookup(addr("100.64.0.21")); d.Owner != "tag:k3s" {
		t.Fatalf("tagged devices are owned by their tag, got %q", d.Owner)
	}
	if tn.size() != 3 {
		t.Fatalf("size %d (IPv6 addresses are not indexed)", tn.size())
	}
}

func TestCgroupHasPod(t *testing.T) {
	uid := "4f1d8fb1-38e4-426e-a73d-d6c9d3b714d2"
	systemd := "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod4f1d8fb1_38e4_426e_a73d_d6c9d3b714d2.slice/cri-containerd-dd2d.scope"
	cgroupfs := "0::/kubepods/burstable/pod4f1d8fb1-38e4-426e-a73d-d6c9d3b714d2/dd2d"
	if !cgroupHasPod(systemd, uid) || !cgroupHasPod(cgroupfs, uid) {
		t.Fatal("pod not matched")
	}
	if cgroupHasPod(systemd, "67a997b4-e50e-4e54-9dbc-31deb08740c0") || cgroupHasPod("0::/system.slice/tailscaled.service", uid) {
		t.Fatal("wrong pod matched")
	}
}

func tsHarness(t *testing.T) (*harness, *TailnetMap) {
	t.Helper()
	h := newHarness(t)
	tn := newTailnetMap()
	if err := tn.update([]byte(sampleStatus)); err != nil {
		t.Fatal(err)
	}
	h.a.res.tn = tn
	h.a.ts = &tsMode{tn: tn}
	return h, tn
}

func TestTailnetClientTrafficIsAttributedToTheDevice(t *testing.T) {
	h, _ := tsHarness(t)
	// A phone using the uk-home exit node: orig src is its tailnet address, the exit node NATs it to the pod IP.
	o := Tuple{Proto: protoTCP, Src: addr("100.64.0.7"), Dst: addr("45.11.36.254"), SPort: 51000, DPort: 443}
	r := Tuple{Proto: protoTCP, Src: addr("45.11.36.254"), Dst: addr("10.42.2.221"), SPort: 443, DPort: 51000}
	h.a.dns.put(dnsAnswer{Name: "s3.eu-central-003.backblazeb2.com", Addr: addr("45.11.36.254"), TTL: 300}, time.Now())
	h.a.event(destroy(30, o, r, 8_000, 4_000_000), time.Now())

	ls := h.lines(t)
	if len(ls) != 1 {
		t.Fatalf("want one line: %s", h.out.String())
	}
	l := ls[0]
	if l.Src.Kind != "tailnet" || l.Src.Name != "pixel-7" || l.Src.Owner != "vivaan@example.com" || l.ExitNode != "uk-home" || l.Dst.Host != "s3.eu-central-003.backblazeb2.com" || l.App != "Backblaze B2" || l.RxBytes != 4_000_000 {
		t.Fatalf("line: %+v", l)
	}
	got := h.metric("podflow_tailnet_bytes_total")
	for _, want := range []string{
		`device="pixel-7",exit_node="uk-home",direction="rx",application="Backblaze B2",category="Storage"} 4e+06`,
		`device="pixel-7",exit_node="uk-home",direction="tx",application="Backblaze B2",category="Storage"} 8000`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if pods := h.metric("podflow_bytes_total"); pods != "" {
		t.Fatalf("tailnet mode must not touch the per-pod series:\n%s", pods)
	}
}

func TestTailnetModeIgnoresTheProxyPodsOwnTraffic(t *testing.T) {
	h, _ := tsHarness(t)
	h.a.res.localIPs.Store(&map[netip.Addr]struct{}{addr("10.42.2.221"): {}, addr("100.64.0.20"): {}})
	// tailscaled's own WireGuard/DERP traffic from the pod address, and traffic from the pod's own tailnet address
	own := Tuple{Proto: protoUDP, Src: addr("10.42.2.221"), Dst: addr("203.0.113.9"), SPort: 41642, DPort: 41641}
	ownR := Tuple{Proto: protoUDP, Src: addr("203.0.113.9"), Dst: addr("10.42.2.221"), SPort: 41641, DPort: 41642}
	h.a.event(destroy(31, own, ownR, 5_000, 5_000), time.Now())
	self := Tuple{Proto: protoTCP, Src: addr("100.64.0.20"), Dst: addr("203.0.113.9"), SPort: 40000, DPort: 443}
	selfR := Tuple{Proto: protoTCP, Src: addr("203.0.113.9"), Dst: addr("100.64.0.20"), SPort: 443, DPort: 40000}
	h.a.event(destroy(32, self, selfR, 5_000, 5_000), time.Now())
	if ls := h.lines(t); len(ls) != 0 || h.metric("podflow_tailnet_bytes_total") != "" {
		t.Fatalf("the proxy pod's own traffic must be ignored: %v", ls)
	}
}

func TestTailnetUnknownDeviceFallsBackToItsAddress(t *testing.T) {
	h, _ := tsHarness(t)
	o := Tuple{Proto: protoTCP, Src: addr("100.100.100.9"), Dst: addr("198.51.100.4"), SPort: 52000, DPort: 443}
	r := Tuple{Proto: protoTCP, Src: addr("198.51.100.4"), Dst: addr("10.42.2.221"), SPort: 443, DPort: 52000}
	h.a.event(destroy(33, o, r, 3_000, 9_000), time.Now())
	if ls := h.lines(t); len(ls) != 1 || ls[0].Src.Name != "100.100.100.9" {
		t.Fatalf("unknown device: %+v", ls)
	}
}

func TestStreamingListMatchesTheWholeListDecode(t *testing.T) {
	list := `{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"4242"},"items":[` +
		string(podJSON("1", "nextcloud", "nextcloud-6d9f7c8b5-abcde", "ReplicaSet", "nextcloud-6d9f7c8b5", "hades-02", "10.42.2.40", false)) + `,` +
		string(podJSON("2", "redis", "redis-0", "StatefulSet", "redis", "hades-02", "10.42.2.41", false)) + `]}`
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "token"), []byte("t"), 0o600)
	old := saDir
	saDir = dir
	defer func() { saDir = old }()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(list)) }))
	defer srv.Close()
	k := newKubeCache()
	k.client, k.baseURL = srv.Client(), srv.URL
	rv, err := k.listOnce("/api/v1/pods", k.applyPod)
	if err != nil || rv != "4242" {
		t.Fatalf("rv=%q err=%v", rv, err)
	}
	if p := k.pod(addr("10.42.2.40")); p == nil || p.Workload != "deploy/nextcloud" {
		t.Fatalf("first item: %+v", p)
	}
	if p := k.pod(addr("10.42.2.41")); p == nil || p.Workload != "sts/redis" {
		t.Fatalf("second item: %+v", p)
	}
	// a list with no items, and "items": null, must not break the decoder
	for _, body := range []string{`{"metadata":{"resourceVersion":"7"},"items":[]}`, `{"items":null,"metadata":{"resourceVersion":"8"}}`} {
		if rv, err := streamList(strings.NewReader(body), func(string, json.RawMessage) {}); err != nil || rv == "" {
			t.Fatalf("%s: rv=%q err=%v", body, rv, err)
		}
	}
}
