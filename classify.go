package main

import (
	"encoding/json"
	"os"
	"strings"
)

// Rule maps a flow to an application and category. The first matching rule wins. A rule matches when
// every field it sets matches (host_suffix and org are "any of").
type Rule struct {
	App        string   `json:"app"`
	Category   string   `json:"category"`
	Proto      string   `json:"proto,omitempty"`       // tcp, udp or icmp
	DPorts     []uint16 `json:"dports,omitempty"`      // the real (post-NAT) destination port
	HostSuffix []string `json:"host_suffix,omitempty"` // destination hostname from DNS
	Org        []string `json:"org,omitempty"`         // destination ASN organisation, substring, case-insensitive
	NS         []string `json:"ns,omitempty"`          // source or destination namespace
	DstKind    string   `json:"dst_kind,omitempty"`
}

// FlowFacts is what rules can see.
type FlowFacts struct {
	Proto   uint8
	DPort   uint16
	DstHost string
	DstOrg  string
	DstKind string
	SrcNS   string
	DstNS   string
}

func protoName(p uint8) string {
	switch p {
	case protoTCP:
		return "tcp"
	case protoUDP:
		return "udp"
	case protoICMP:
		return "icmp"
	}
	return "other"
}

func (r *Rule) matches(f *FlowFacts) bool {
	if r.Proto != "" && r.Proto != protoName(f.Proto) {
		return false
	}
	if len(r.DPorts) > 0 {
		ok := false
		for _, p := range r.DPorts {
			if p == f.DPort {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(r.HostSuffix) > 0 || len(r.Org) > 0 {
		ok := false
		for _, s := range r.HostSuffix {
			if f.DstHost == s || strings.HasSuffix(f.DstHost, "."+s) {
				ok = true
				break
			}
		}
		if !ok && f.DstOrg != "" {
			up := strings.ToUpper(f.DstOrg)
			for _, o := range r.Org {
				if strings.Contains(up, strings.ToUpper(o)) {
					ok = true
					break
				}
			}
		}
		if !ok {
			return false
		}
	}
	if len(r.NS) > 0 {
		ok := false
		for _, n := range r.NS {
			if n == f.SrcNS || n == f.DstNS {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if r.DstKind != "" && r.DstKind != f.DstKind {
		return false
	}
	return true
}

// Classifier applies an ordered rule list.
type Classifier struct{ rules []Rule }

// newClassifier prepends the rules in file (a JSON array, may be "") to the built-in defaults.
func newClassifier(file string) (*Classifier, error) {
	c := &Classifier{}
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &c.rules); err != nil {
			return nil, err
		}
	}
	c.rules = append(c.rules, defaultRules...)
	return c, nil
}

// classify returns the application, category and whether a specific rule matched.
func (c *Classifier) classify(f *FlowFacts) (app, category string, specific bool) {
	for i := range c.rules {
		if c.rules[i].matches(f) {
			return c.rules[i].App, c.rules[i].Category, true
		}
	}
	return "unclassified", "unclassified", false
}

var defaultRules = []Rule{
	{App: "Flannel", Category: "Overlay", Proto: "udp", DPorts: []uint16{8472}},
	{App: "ICMP", Category: "Network", Proto: "icmp"},
	{App: "DNS", Category: "DNS", DPorts: []uint16{53, 853}},
	{App: "Tailscale", Category: "VPN", Proto: "udp", DPorts: []uint16{41641, 41642, 3478}},
	{App: "Tailscale", Category: "VPN", HostSuffix: []string{"tailscale.com", "tailscale.io"}},
	{App: "WireGuard", Category: "VPN", Proto: "udp", DPorts: []uint16{51820}},
	{App: "Kubernetes API", Category: "Kubernetes", Proto: "tcp", DPorts: []uint16{6443}},
	{App: "etcd", Category: "Kubernetes", Proto: "tcp", DPorts: []uint16{2379, 2380, 2381}},
	{App: "Kubelet", Category: "Kubernetes", Proto: "tcp", DPorts: []uint16{10250, 10249}},
	{App: "Containerd", Category: "Kubernetes", Proto: "tcp", DPorts: []uint16{10010}},
	{App: "NAT traversal", Category: "Network", Proto: "udp", DPorts: []uint16{1900, 5350, 5351}},
	{App: "iSCSI", Category: "Storage", Proto: "tcp", DPorts: []uint16{3260}},
	{App: "Longhorn", Category: "Storage", NS: []string{"longhorn-system"}},
	{App: "PostgreSQL", Category: "Database", Proto: "tcp", DPorts: []uint16{5432}},
	{App: "MongoDB", Category: "Database", Proto: "tcp", DPorts: []uint16{27017}},
	{App: "Redis", Category: "Cache", Proto: "tcp", DPorts: []uint16{6379, 26379}},
	{App: "MQTT", Category: "Messaging", Proto: "tcp", DPorts: []uint16{1883, 8883}},
	{App: "LDAP", Category: "Auth", Proto: "tcp", DPorts: []uint16{389, 636, 3890, 6360}},
	{App: "SMTP", Category: "Email", Proto: "tcp", DPorts: []uint16{25, 465, 587, 2525}},
	{App: "NTP", Category: "System", Proto: "udp", DPorts: []uint16{123}},
	{App: "SSH", Category: "RemoteAccess", Proto: "tcp", DPorts: []uint16{22}},
	{App: "Matrix Federation", Category: "Messaging", Proto: "tcp", DPorts: []uint16{8448}},
	{App: "Metrics", Category: "Monitoring", Proto: "tcp", DPorts: []uint16{9090, 9100, 9101, 9121, 9153, 9187, 9402, 9403, 9440, 9477}},
	{App: "Backblaze B2", Category: "Storage", HostSuffix: []string{"backblazeb2.com", "backblaze.com"}, Org: []string{"BACKBLAZE"}},
	{App: "Cloudflare", Category: "Web", HostSuffix: []string{"cloudflare.com", "cloudflare-dns.com"}, Org: []string{"CLOUDFLARE"}},
	{App: "Google", Category: "Web", HostSuffix: []string{"googleapis.com", "google.com", "gstatic.com", "googleusercontent.com"}, Org: []string{"GOOGLE"}},
	{App: "GitHub", Category: "Development", HostSuffix: []string{"github.com", "githubusercontent.com", "ghcr.io"}, Org: []string{"GITHUB"}},
	{App: "Container Registry", Category: "Development", HostSuffix: []string{"docker.io", "docker.com", "gcr.io", "registry.k8s.io", "quay.io"}},
	{App: "AWS", Category: "Cloud", HostSuffix: []string{"amazonaws.com"}, Org: []string{"AMAZON"}},
	{App: "Oracle Cloud", Category: "Cloud", HostSuffix: []string{"oraclecloud.com", "oracle.com"}, Org: []string{"ORACLE"}},
	{App: "Microsoft", Category: "Cloud", HostSuffix: []string{"microsoft.com", "azure.com"}, Org: []string{"MICROSOFT"}},
	{App: "Let's Encrypt", Category: "Web", HostSuffix: []string{"letsencrypt.org"}},
	{App: "SMTP2GO", Category: "Email", HostSuffix: []string{"smtp2go.com"}},
	{App: "QUIC", Category: "Web", Proto: "udp", DPorts: []uint16{443}},
	{App: "TLS", Category: "Web", Proto: "tcp", DPorts: []uint16{443}},
	{App: "HTTP", Category: "Web", Proto: "tcp", DPorts: []uint16{80, 81, 6080, 8080, 8082, 8008, 8000, 3000, 4180, 9091, 9980}},
}
