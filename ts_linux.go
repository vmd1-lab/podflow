//go:build linux

package main

import (
	"fmt"
	"os"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// tsWorker follows one Tailscale pod (an exit node or subnet router) from inside its network namespace.
type tsWorker struct {
	pod  *Pod
	pid  int
	stop chan struct{}
	done chan struct{}
}

type tsManager struct {
	cfg     Config
	kube    *KubeCache
	dns     *dnsCache
	geo     *GeoIP
	cls     *Classifier
	m       *Metrics
	out     *lineWriter
	workers map[string]*tsWorker
}

func (w *tsWorker) alive() bool {
	select {
	case <-w.done:
		return false
	default:
		return true
	}
}

// run watches the pod's conntrack table. The goroutine is locked to its OS thread and moves that thread
// into the pod's network namespace; it is never unlocked, so the runtime discards the thread when the
// goroutine returns instead of reusing a thread that sits in the wrong namespace. Sockets created here
// stay bound to the pod's namespace for good, so the goroutines reading them can run anywhere.
func (w *tsWorker) run(m *tsManager) {
	defer close(w.done)
	runtime.LockOSThread()

	nsf, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", w.pid))
	if err != nil {
		logf("%s: open netns: %v", w.pod.Name, err)
		return
	}
	err = unix.Setns(int(nsf.Fd()), unix.CLONE_NEWNET)
	nsf.Close()
	if err != nil {
		logf("%s: setns (needs SYS_ADMIN and hostPID): %v", w.pod.Name, err)
		return
	}

	// Conntrack accounting is per network namespace and off in a new one, so the host-wide setting made by
	// `podflow -init` does not cover the pod. /proc/sys follows the namespace of the calling thread, which
	// is now the pod's. (Needs a writable /proc/sys: the container is privileged.) Flows that started
	// before this carry no counters and are skipped until they end.
	for _, name := range []string{"nf_conntrack_acct", "nf_conntrack_timestamp"} {
		if err := os.WriteFile("/proc/sys/net/netfilter/"+name, []byte("1"), 0o644); err != nil {
			logf("%s: enabling %s in the pod's namespace: %v", w.pod.Name, name, err)
		}
	}

	sock := fmt.Sprintf("/proc/%d/root/tmp/tailscaled.sock", w.pid)
	tn := newTailnetMap()
	if err := tn.refresh(sock); err != nil {
		logf("%s: tailscaled status: %v", w.pod.Name, err)
	}
	res := newResolver(m.cfg.Node, m.kube, m.dns, m.geo)
	res.tn = tn
	res.fibTrie = fmt.Sprintf("/proc/%d/net/fib_trie", w.pid)
	res.refreshLocalIPs()

	a := newAgent(m.cfg, m.kube, res, m.dns, m.cls, m.m, m.out)
	a.ts = &tsMode{tn: tn}

	lis, err := newCTListener()
	if err != nil {
		logf("%s: conntrack events: %v", w.pod.Name, err)
		return
	}
	defer lis.close()
	events := make(chan CTEvent, 4096)
	lost := make(chan struct{}, 1)
	go lis.run(events, lost)
	if closeDNS, err := sniffDNS(m.dns); err == nil {
		defer closeDNS()
	}

	logf("following %s (exit node %q, pid %d): %d tailnet devices known", w.pod.Name, tn.exitNode(), w.pid, tn.size())
	now := time.Now()
	a.dump(now)
	lastDump, lastAgg, lastTN, lastLocal := now, now, now, now
	needDump := false
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	drain := func() {
		for i := 0; i < 100000; i++ {
			select {
			case ev := <-events:
				a.event(ev, time.Now())
			default:
				return
			}
		}
	}
	for {
		select {
		case <-w.stop:
			return
		case ev := <-events:
			a.event(ev, time.Now())
		case <-lost:
			needDump = true
		case now := <-tick.C:
			drain()
			if needDump || now.Sub(lastDump) >= m.cfg.DumpEvery {
				a.dump(now)
				lastDump, needDump = now, false
			}
			if now.Sub(lastAgg) >= m.cfg.AggWindow {
				a.flushAggregates(now)
				a.pruneClosed(now)
				lastAgg = now
			}
			if now.Sub(a.lastActive) >= m.cfg.ActiveEvery {
				a.emitActive(now)
			}
			if now.Sub(lastTN) >= time.Minute {
				if err := tn.refresh(sock); err != nil {
					logf("%s: tailscaled status: %v", w.pod.Name, err)
				}
				m.m.set("podflow_tailnet_devices", lbl("exit_node", tn.exitNode()), float64(tn.size()), now)
				lastTN = now
			}
			if now.Sub(lastLocal) >= time.Minute {
				res.refreshLocalIPs()
				lastLocal = now
			}
		}
	}
}

// sync starts a worker for every Tailscale proxy pod on this node and stops workers of pods that are gone.
func (m *tsManager) sync() {
	want := m.kube.podsOn(m.cfg.Node, "tailscale", "ts-")
	for uid, w := range m.workers {
		if want[uid] == nil || !w.alive() {
			close(w.stop)
			delete(m.workers, uid)
		}
	}
	for uid, pod := range want {
		if m.workers[uid] != nil {
			continue
		}
		pid := findTailscaledPID(uid)
		if pid == 0 {
			continue // not running yet
		}
		w := &tsWorker{pod: pod, pid: pid, stop: make(chan struct{}), done: make(chan struct{})}
		m.workers[uid] = w
		go w.run(m)
	}
}

// loop starts a worker for each Tailscale proxy pod on this node (and stops workers of pods that are gone).
// It runs inside the main podflow process and shares its kube cache, DNS cache, GeoIP, classifier, metrics
// and output: a second pod per node was too much for the 1GB edge nodes (each pod costs a container shim,
// a pause container and its own caches), and nodes without Tailscale pods pay nothing here.
func (m *tsManager) loop() {
	for {
		m.sync()
		time.Sleep(15 * time.Second)
	}
}
