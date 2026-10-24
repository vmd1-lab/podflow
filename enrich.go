package main

import (
	"bufio"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Endpoint is one end of a flow, identified as precisely as the cluster allows.
type Endpoint struct {
	Kind     string // pod, node, service, external, tailnet, lan
	NS       string
	Name     string
	Workload string
	IP       netip.Addr
	Port     uint16
	Local    bool // lives on this node (pod on this node, or this node itself)
	Host     string
	Country  string
	Org      string
	Owner    string // tailnet devices: login name or tag of the owner
}

// key identifies an endpoint for aggregation (ports excluded).
func (e *Endpoint) key() string {
	switch e.Kind {
	case "pod", "node", "service":
		return e.Kind + "/" + e.NS + "/" + e.Name
	}
	return e.Kind + "/" + e.IP.String()
}

// clusterEndpoint reports whether the endpoint is something this cluster runs.
func (e *Endpoint) clusterEndpoint() bool {
	return e.Kind == "pod" || e.Kind == "node" || e.Kind == "service"
}

// Resolver turns IP addresses into endpoints.
type Resolver struct {
	node     string
	kube     *KubeCache
	dns      *dnsCache
	geo      *GeoIP
	tn       *TailnetMap // set in tailnet mode (podflow -ts): names tailnet devices
	fibTrie  string
	localIPs atomic.Pointer[map[netip.Addr]struct{}]
	unknown  atomic.Uint64 // private addresses nothing in the cluster claims
}

func newResolver(node string, kube *KubeCache, dns *dnsCache, geo *GeoIP) *Resolver {
	r := &Resolver{node: node, kube: kube, dns: dns, geo: geo, fibTrie: "/proc/net/fib_trie"}
	r.refreshLocalIPs()
	return r
}

// refreshLocalIPs reads this host's own addresses from /proc/net/fib_trie (visible because the agent
// runs in the host network namespace).
func (r *Resolver) refreshLocalIPs() {
	f, err := os.Open(r.fibTrie)
	if err != nil {
		return
	}
	defer f.Close()
	m := map[netip.Addr]struct{}{}
	var last netip.Addr
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "|--"):
			last, _ = netip.ParseAddr(strings.TrimSpace(strings.TrimPrefix(line, "|--")))
		case strings.HasPrefix(line, "/32 host LOCAL") && last.IsValid():
			m[last] = struct{}{}
		}
	}
	r.localIPs.Store(&m)
}

func (r *Resolver) isLocalIP(ip netip.Addr) bool {
	m := r.localIPs.Load()
	if m == nil {
		return false
	}
	_, ok := (*m)[ip]
	return ok
}

var (
	cgnat   = netip.MustParsePrefix("100.64.0.0/10")
	private = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("127.0.0.0/8"),
	}
)

func isPrivate(ip netip.Addr) bool {
	for _, p := range private {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (r *Resolver) resolve(ip netip.Addr, port uint16, now time.Time) Endpoint {
	e := Endpoint{IP: ip, Port: port}
	if r.tn != nil && cgnat.Contains(ip) {
		// tailnet mode: a known device wins over everything else (a k3s node can be a client too)
		e.Kind, e.Name = "tailnet", ip.String()
		if d, ok := r.tn.lookup(ip); ok {
			e.Name, e.Owner = d.Name, d.Owner
		}
		return e
	}
	if r.isLocalIP(ip) {
		e.Kind, e.NS, e.Name, e.Workload, e.Local = "node", "_host", r.node, "node/"+r.node, true
		return e
	}
	if p := r.kube.pod(ip); p != nil {
		e.Kind, e.NS, e.Name, e.Workload, e.Local = "pod", p.NS, p.Name, p.Workload, p.Node == r.node
		return e
	}
	if n, ok := r.kube.node(ip); ok {
		e.Kind, e.NS, e.Name, e.Workload, e.Local = "node", "_host", n, "node/"+n, n == r.node
		return e
	}
	if s, ok := r.kube.service(ip); ok {
		e.Kind, e.NS, e.Name = "service", s.NS, s.Name
		return e
	}
	switch {
	case cgnat.Contains(ip):
		e.Kind = "tailnet"
	case isPrivate(ip):
		e.Kind = "lan"
		r.unknown.Add(1)
	default:
		e.Kind = "external"
		e.Host = r.dns.lookup(ip, now)
		g := r.geo.lookup(ip)
		e.Country, e.Org = g.country, g.org
	}
	return e
}

// ---- GeoIP ----

type geoRes struct{ country, org string }

// GeoIP looks addresses up in the GeoLite2 Country and ASN databases that geoip-updater keeps on every
// node. Both are optional: a missing database just leaves its field empty.
type GeoIP struct {
	dir     string
	mu      sync.Mutex
	country *maxminddb.Reader
	asn     *maxminddb.Reader
	mtimes  map[string]time.Time
	cache   map[netip.Addr]geoRes
}

func newGeoIP(dir string) *GeoIP {
	g := &GeoIP{dir: dir, mtimes: map[string]time.Time{}, cache: map[netip.Addr]geoRes{}}
	g.reload()
	return g
}

func (g *GeoIP) open(name string, cur *maxminddb.Reader) *maxminddb.Reader {
	path := g.dir + "/" + name
	st, err := os.Stat(path)
	if err != nil {
		return cur
	}
	if cur != nil && st.ModTime().Equal(g.mtimes[name]) {
		return cur
	}
	r, err := maxminddb.Open(path)
	if err != nil {
		logf("geoip %s: %v", name, err)
		return cur
	}
	g.mtimes[name] = st.ModTime()
	g.cache = map[netip.Addr]geoRes{}
	return r
}

// reload picks up databases that geoip-updater replaced. The old readers are left to the GC; the
// updater swaps files by rename so open mappings stay valid.
func (g *GeoIP) reload() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.country = g.open("GeoLite2-Country.mmdb", g.country)
	g.asn = g.open("GeoLite2-ASN.mmdb", g.asn)
}

func (g *GeoIP) available() (country, asn bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.country != nil, g.asn != nil
}

func (g *GeoIP) lookup(ip netip.Addr) geoRes {
	g.mu.Lock()
	defer g.mu.Unlock()
	if r, ok := g.cache[ip]; ok {
		return r
	}
	var res geoRes
	if g.country != nil {
		var rec struct {
			Country struct {
				ISOCode string `maxminddb:"iso_code"`
			} `maxminddb:"country"`
		}
		if g.country.Lookup(ip).Decode(&rec) == nil {
			res.country = rec.Country.ISOCode
		}
	}
	if g.asn != nil {
		var rec struct {
			Org string `maxminddb:"autonomous_system_organization"`
		}
		if g.asn.Lookup(ip).Decode(&rec) == nil {
			res.org = rec.Org
		}
	}
	if len(g.cache) >= 20000 {
		g.cache = map[netip.Addr]geoRes{}
	}
	g.cache[ip] = res
	return res
}
