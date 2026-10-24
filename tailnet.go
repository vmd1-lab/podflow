package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// device is a tailnet device as the Tailscale pod's own tailscaled knows it.
type device struct {
	Name  string // MagicDNS name's first label (unique in the tailnet), else the host name
	Owner string // login name of the owning user, or the first tag for tagged devices
}

// TailnetMap maps tailnet addresses to devices. It is filled from the local API of the tailscaled running
// in the exit-node / subnet-router pod, so no Tailscale API key or OAuth client is needed (and nothing
// expires): a node knows every peer that its access rules let it talk to, which includes every client that
// uses it as an exit node or subnet router.
type TailnetMap struct {
	mu    sync.RWMutex
	byIP  map[netip.Addr]device
	self  string
	selfs map[netip.Addr]struct{}
}

func newTailnetMap() *TailnetMap {
	return &TailnetMap{byIP: map[netip.Addr]device{}, selfs: map[netip.Addr]struct{}{}}
}

func (t *TailnetMap) lookup(ip netip.Addr) (device, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	d, ok := t.byIP[ip]
	return d, ok
}

func (t *TailnetMap) exitNode() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.self
}

func (t *TailnetMap) isSelf(ip netip.Addr) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	_, ok := t.selfs[ip]
	return ok
}

func (t *TailnetMap) size() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.byIP)
}

// The slice of `tailscale status --json` (GET /localapi/v0/status) that is used.
type lapiPeer struct {
	HostName     string   `json:"HostName"`
	DNSName      string   `json:"DNSName"`
	TailscaleIPs []string `json:"TailscaleIPs"`
	UserID       int64    `json:"UserID"`
	Tags         []string `json:"Tags"`
}

type lapiStatus struct {
	Self         lapiPeer            `json:"Self"`
	TailscaleIPs []string            `json:"TailscaleIPs"`
	Peer         map[string]lapiPeer `json:"Peer"`
	User         map[string]struct {
		LoginName   string `json:"LoginName"`
		DisplayName string `json:"DisplayName"`
	} `json:"User"`
}

func deviceName(p lapiPeer) string {
	if l, _, ok := strings.Cut(strings.TrimSuffix(p.DNSName, "."), "."); ok && l != "" {
		return l
	}
	return p.HostName
}

// update replaces the map from a status document.
func (t *TailnetMap) update(raw []byte) error {
	var st lapiStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	owner := func(p lapiPeer) string {
		if u, ok := st.User[strconv.FormatInt(p.UserID, 10)]; ok && u.LoginName != "" && len(p.Tags) == 0 {
			return u.LoginName
		}
		if len(p.Tags) > 0 {
			return p.Tags[0]
		}
		if u, ok := st.User[strconv.FormatInt(p.UserID, 10)]; ok {
			return u.LoginName
		}
		return ""
	}
	byIP := map[netip.Addr]device{}
	selfs := map[netip.Addr]struct{}{}
	for _, s := range append(st.TailscaleIPs, st.Self.TailscaleIPs...) {
		if a, err := netip.ParseAddr(s); err == nil {
			selfs[a] = struct{}{}
		}
	}
	for _, p := range st.Peer {
		d := device{Name: deviceName(p), Owner: owner(p)}
		for _, s := range p.TailscaleIPs {
			if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
				byIP[a] = d
			}
		}
	}
	t.mu.Lock()
	t.byIP, t.selfs, t.self = byIP, selfs, deviceName(st.Self)
	t.mu.Unlock()
	return nil
}

// fetchTailscaledStatus asks the tailscaled behind a unix socket for its status. Inside a pod the socket is
// /tmp/tailscaled.sock; from the host it is reachable as /proc/<pid>/root/tmp/tailscaled.sock.
func fetchTailscaledStatus(sock string) ([]byte, error) {
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", sock)
			},
		},
	}
	// The local API insists on this exact Host.
	resp, err := client.Get("http://local-tailscaled.sock/localapi/v0/status")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return nil, fmt.Errorf("tailscaled local api: %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
}

// refresh reloads the map from the tailscaled behind sock.
func (t *TailnetMap) refresh(sock string) error {
	raw, err := fetchTailscaledStatus(sock)
	if err != nil {
		return err
	}
	return t.update(raw)
}

// cgroupHasPod reports whether a /proc/<pid>/cgroup file belongs to the pod with this UID. The kubelet
// names the cgroup ...-pod<uid with dashes as underscores>.slice (systemd driver) or .../pod<uid> (cgroupfs).
func cgroupHasPod(cgroup, uid string) bool {
	return strings.Contains(cgroup, "pod"+strings.ReplaceAll(uid, "-", "_")) || strings.Contains(cgroup, "pod"+uid)
}

// findTailscaledPID returns the host PID of the tailscaled process in the pod with this UID, or 0.
func findTailscaledPID(uid string) int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
		if err != nil || strings.TrimSpace(string(comm)) != "tailscaled" {
			continue
		}
		cg, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
		if err != nil {
			continue
		}
		if cgroupHasPod(string(cg), uid) {
			return pid
		}
	}
	return 0
}
