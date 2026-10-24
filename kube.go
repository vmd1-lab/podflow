package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// saDir is where the pod's service account token and CA are mounted (a variable so tests can point elsewhere).
var saDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// Pod is the slice of a Kubernetes pod the agent needs to attribute traffic.
type Pod struct {
	UID      string
	NS       string
	Name     string
	Workload string
	Node     string
	IP       netip.Addr
	HostNet  bool
}

// Service is a Kubernetes Service and every address clients may use to reach it.
type Service struct {
	NS   string
	Name string
}

// KubeCache keeps pods, Services and nodes in memory, fed by list+watch against the API server.
type KubeCache struct {
	mu       sync.RWMutex
	podByIP  map[netip.Addr]*Pod
	podByUID map[string]*Pod
	svcByIP  map[netip.Addr]Service
	svcByUID map[string][]netip.Addr
	nodeByIP map[netip.Addr]string
	nodeUIDs map[string][]netip.Addr

	client  *http.Client
	baseURL string
	ready   [3]chan struct{}
}

func newKubeCache() *KubeCache {
	k := &KubeCache{
		podByIP:  map[netip.Addr]*Pod{},
		podByUID: map[string]*Pod{},
		svcByIP:  map[netip.Addr]Service{},
		svcByUID: map[string][]netip.Addr{},
		nodeByIP: map[netip.Addr]string{},
		nodeUIDs: map[string][]netip.Addr{},
	}
	for i := range k.ready {
		k.ready[i] = make(chan struct{})
	}
	return k
}

// ---- lookups ----

func (k *KubeCache) pod(ip netip.Addr) *Pod {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.podByIP[ip]
}

// podsOn returns the pods on a node in a namespace whose names start with prefix, by UID.
func (k *KubeCache) podsOn(node, ns, prefix string) map[string]*Pod {
	k.mu.RLock()
	defer k.mu.RUnlock()
	out := map[string]*Pod{}
	for uid, p := range k.podByUID {
		if p.Node == node && p.NS == ns && strings.HasPrefix(p.Name, prefix) {
			out[uid] = p
		}
	}
	return out
}

func (k *KubeCache) service(ip netip.Addr) (Service, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	s, ok := k.svcByIP[ip]
	return s, ok
}

func (k *KubeCache) node(ip netip.Addr) (string, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	n, ok := k.nodeByIP[ip]
	return n, ok
}

func (k *KubeCache) counts() (pods, services, nodes int) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return len(k.podByUID), len(k.svcByUID), len(k.nodeUIDs)
}

// ---- API object shapes (only the fields we use) ----

type objMeta struct {
	Name            string            `json:"name"`
	Namespace       string            `json:"namespace"`
	UID             string            `json:"uid"`
	ResourceVersion string            `json:"resourceVersion"`
	Annotations     map[string]string `json:"annotations"`
	Labels          map[string]string `json:"labels"`
	OwnerReferences []struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"ownerReferences"`
}

type podObj struct {
	Metadata objMeta `json:"metadata"`
	Spec     struct {
		NodeName    string `json:"nodeName"`
		HostNetwork bool   `json:"hostNetwork"`
	} `json:"spec"`
	Status struct {
		PodIP  string `json:"podIP"`
		PodIPs []struct {
			IP string `json:"ip"`
		} `json:"podIPs"`
	} `json:"status"`
}

type svcObj struct {
	Metadata objMeta `json:"metadata"`
	Spec     struct {
		ClusterIP   string   `json:"clusterIP"`
		ClusterIPs  []string `json:"clusterIPs"`
		ExternalIPs []string `json:"externalIPs"`
	} `json:"spec"`
	Status struct {
		LoadBalancer struct {
			Ingress []struct {
				IP string `json:"ip"`
			} `json:"ingress"`
		} `json:"loadBalancer"`
	} `json:"status"`
}

type nodeObj struct {
	Metadata objMeta `json:"metadata"`
	Spec     struct {
		PodCIDR string `json:"podCIDR"`
	} `json:"spec"`
	Status struct {
		Addresses []struct {
			Type    string `json:"type"`
			Address string `json:"address"`
		} `json:"addresses"`
	} `json:"status"`
}

var (
	rsHashSuffix  = regexp.MustCompile(`-[bcdfghjklmnpqrstvwxz2456789]{5,10}$`)
	cronJobSuffix = regexp.MustCompile(`-\d{8,}$`)
)

// workloadOf names the controller that owns a pod: deploy/x, sts/x, ds/x, cronjob/x, job/x or pod/x.
func workloadOf(p *podObj) string {
	for _, o := range p.Metadata.OwnerReferences {
		switch o.Kind {
		case "ReplicaSet":
			return "deploy/" + rsHashSuffix.ReplaceAllString(o.Name, "")
		case "StatefulSet":
			return "sts/" + o.Name
		case "DaemonSet":
			return "ds/" + o.Name
		case "Job":
			if cronJobSuffix.MatchString(o.Name) {
				return "cronjob/" + cronJobSuffix.ReplaceAllString(o.Name, "")
			}
			return "job/" + o.Name
		default:
			return strings.ToLower(o.Kind) + "/" + o.Name
		}
	}
	return "pod/" + p.Metadata.Name
}

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
			out = append(out, a)
		}
	}
	return out
}

// ---- cache updates ----

func (k *KubeCache) applyPod(typ string, raw json.RawMessage) {
	var p podObj
	if json.Unmarshal(raw, &p) != nil {
		return
	}
	uid := p.Metadata.UID
	k.mu.Lock()
	defer k.mu.Unlock()
	if old := k.podByUID[uid]; old != nil {
		if k.podByIP[old.IP] == old {
			delete(k.podByIP, old.IP)
		}
		delete(k.podByUID, uid)
	}
	if typ == "DELETED" {
		return
	}
	ip := addrs(p.Status.PodIP)
	if len(ip) == 0 {
		return
	}
	pod := &Pod{UID: uid, NS: p.Metadata.Namespace, Name: p.Metadata.Name, Workload: workloadOf(&p), Node: p.Spec.NodeName, IP: ip[0], HostNet: p.Spec.HostNetwork}
	k.podByUID[uid] = pod
	if !pod.HostNet {
		k.podByIP[pod.IP] = pod
	}
}

func (k *KubeCache) applyService(typ string, raw json.RawMessage) {
	var s svcObj
	if json.Unmarshal(raw, &s) != nil {
		return
	}
	uid := s.Metadata.UID
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, a := range k.svcByUID[uid] {
		delete(k.svcByIP, a)
	}
	delete(k.svcByUID, uid)
	if typ == "DELETED" {
		return
	}
	var all []string
	all = append(all, s.Spec.ClusterIP)
	all = append(all, s.Spec.ClusterIPs...)
	all = append(all, s.Spec.ExternalIPs...)
	for _, i := range s.Status.LoadBalancer.Ingress {
		all = append(all, i.IP)
	}
	ips := addrs(all...)
	svc := Service{NS: s.Metadata.Namespace, Name: s.Metadata.Name}
	for _, a := range ips {
		k.svcByIP[a] = svc
	}
	k.svcByUID[uid] = ips
}

func (k *KubeCache) applyNode(typ string, raw json.RawMessage) {
	var n nodeObj
	if json.Unmarshal(raw, &n) != nil {
		return
	}
	name := n.Metadata.Name
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, a := range k.nodeUIDs[name] {
		if k.nodeByIP[a] == name {
			delete(k.nodeByIP, a)
		}
	}
	delete(k.nodeUIDs, name)
	if typ == "DELETED" {
		return
	}
	var all []string
	for _, a := range n.Status.Addresses {
		if a.Type == "InternalIP" || a.Type == "ExternalIP" {
			all = append(all, a.Address)
		}
	}
	for _, key := range []string{"flannel.alpha.coreos.com/public-ip", "k3s.io/internal-ip", "k3s.io/external-ip"} {
		if v := n.Metadata.Annotations[key]; v != "" {
			all = append(all, strings.Split(v, ",")...)
		}
	}
	// node.vmd1.dev/public-ip is the node's public address where the node object only knows its Tailscale one.
	if v := n.Metadata.Labels["node.vmd1.dev/public-ip"]; v != "" {
		all = append(all, v)
	}
	// flannel.1 carries the subnet's .0 address and cni0 the .1 gateway; host-network pods and node
	// processes reach other nodes' pods from those.
	if pfx, err := netip.ParsePrefix(n.Spec.PodCIDR); err == nil && pfx.Addr().Is4() {
		b := pfx.Masked().Addr().As4()
		all = append(all, netip.AddrFrom4(b).String())
		b[3] = 1
		all = append(all, netip.AddrFrom4(b).String())
	}
	ips := addrs(all...)
	for _, a := range ips {
		k.nodeByIP[a] = name
	}
	k.nodeUIDs[name] = ips
}

// ---- API access ----

func (k *KubeCache) initClient() error {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return fmt.Errorf("KUBERNETES_SERVICE_HOST/PORT not set (not running in a pod?)")
	}
	ca, err := os.ReadFile(filepath.Join(saDir, "ca.crt"))
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	k.client = &http.Client{Transport: &http.Transport{
		TLSClientConfig:     &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
	}}
	k.baseURL = "https://" + net.JoinHostPort(host, port)
	return nil
}

func (k *KubeCache) get(ctx context.Context, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	tok, err := os.ReadFile(filepath.Join(saDir, "token"))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	req.Header.Set("Accept", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s: %s", path, resp.Status, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

type listResp struct {
	Metadata struct {
		ResourceVersion string `json:"resourceVersion"`
	} `json:"metadata"`
	Items []json.RawMessage `json:"items"`
}

// streamList decodes a Kubernetes list one item at a time, so the whole response (about 3MB for this
// cluster's pods) is never held in memory: the 1GB edge nodes have almost no headroom and a start-up spike
// of tens of MB is enough to tip them into page-cache thrashing.
func streamList(r io.Reader, apply func(typ string, raw json.RawMessage)) (rv string, err error) {
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return "", fmt.Errorf("list: expected an object: %v", err)
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch key {
		case "metadata":
			var m struct {
				ResourceVersion string `json:"resourceVersion"`
			}
			if err := dec.Decode(&m); err != nil {
				return "", err
			}
			rv = m.ResourceVersion
		case "items":
			if t, err := dec.Token(); err != nil {
				return "", err
			} else if t == nil { // "items": null
				continue
			}
			for dec.More() {
				var it json.RawMessage
				if err := dec.Decode(&it); err != nil {
					return "", err
				}
				apply("ADDED", it)
			}
			if _, err := dec.Token(); err != nil { // closing ]
				return "", err
			}
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return "", err
			}
		}
	}
	return rv, nil
}

type watchEvent struct {
	Type   string          `json:"type"`
	Object json.RawMessage `json:"object"`
}

// run lists and then watches one resource kind forever, relisting when the watch breaks or the
// resource version expires.
func (k *KubeCache) run(idx int, path string, apply func(typ string, raw json.RawMessage)) {
	signalled := false
	for {
		rv, err := k.listOnce(path, apply)
		if err != nil {
			logf("kube list %s: %v", path, err)
			time.Sleep(5 * time.Second)
			continue
		}
		if !signalled {
			close(k.ready[idx])
			signalled = true
		}
		if err := k.watchOnce(path, rv, apply); err != nil {
			logf("kube watch %s: %v", path, err)
			time.Sleep(2 * time.Second)
		}
	}
}

func (k *KubeCache) listOnce(path string, apply func(typ string, raw json.RawMessage)) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := k.get(ctx, path)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	return streamList(resp.Body, apply)
}

func (k *KubeCache) watchOnce(path, rv string, apply func(typ string, raw json.RawMessage)) error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	resp, err := k.get(ctx, fmt.Sprintf("%s?watch=1&allowWatchBookmarks=true&timeoutSeconds=300&resourceVersion=%s", path, rv))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	r := bufio.NewReaderSize(resp.Body, 64<<10)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 1 {
			var ev watchEvent
			if json.Unmarshal(line, &ev) == nil {
				switch ev.Type {
				case "ADDED", "MODIFIED", "DELETED":
					apply(ev.Type, ev.Object)
				case "ERROR":
					return fmt.Errorf("watch error event (relisting)")
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

// start loads the caches and keeps them current. With fixtureDir set it reads pods.json,
// services.json and nodes.json (kubectl get -o json) once instead, for testing off-cluster.
func (k *KubeCache) start(fixtureDir string) error {
	if fixtureDir != "" {
		for _, f := range []struct {
			file  string
			apply func(string, json.RawMessage)
		}{{"pods.json", k.applyPod}, {"services.json", k.applyService}, {"nodes.json", k.applyNode}} {
			b, err := os.ReadFile(filepath.Join(fixtureDir, f.file))
			if err != nil {
				return err
			}
			var l listResp
			if err := json.Unmarshal(b, &l); err != nil {
				return err
			}
			for _, it := range l.Items {
				f.apply("ADDED", it)
			}
		}
		return nil
	}
	if err := k.initClient(); err != nil {
		return err
	}
	go k.run(0, "/api/v1/pods", k.applyPod)
	go k.run(1, "/api/v1/services", k.applyService)
	go k.run(2, "/api/v1/nodes", k.applyNode)
	deadline := time.After(90 * time.Second)
	for i := range k.ready {
		select {
		case <-k.ready[i]:
		case <-deadline:
			return fmt.Errorf("timed out waiting for the initial kube lists")
		}
	}
	return nil
}
