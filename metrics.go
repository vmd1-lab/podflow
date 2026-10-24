package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

type sample struct {
	v float64
	t time.Time
}

type family struct {
	name, help, typ string
	prunable        bool
	samples         map[string]*sample
}

// Metrics is a small Prometheus text-format registry. The official client library is deliberately
// not used: it is several MB of binary and heap the 1GB edge nodes cannot spare.
type Metrics struct {
	mu   sync.Mutex
	fams map[string]*family
}

func newMetrics() *Metrics { return &Metrics{fams: map[string]*family{}} }

// declare registers a family. Prunable families drop series that stop updating (pods that are gone).
func (m *Metrics) declare(name, typ, help string, prunable bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fams[name] = &family{name: name, help: help, typ: typ, prunable: prunable, samples: map[string]*sample{}}
}

func (m *Metrics) add(name, labels string, d float64, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.fams[name]
	s := f.samples[labels]
	if s == nil {
		s = &sample{}
		f.samples[labels] = s
	}
	s.v += d
	s.t = now
}

func (m *Metrics) set(name, labels string, v float64, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.fams[name]
	s := f.samples[labels]
	if s == nil {
		s = &sample{}
		f.samples[labels] = s
	}
	s.v, s.t = v, now
}

// prune removes series in prunable families that have not been updated since before.
func (m *Metrics) prune(before time.Time) (removed int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.fams {
		if !f.prunable {
			continue
		}
		for k, s := range f.samples {
			if s.t.Before(before) {
				delete(f.samples, k)
				removed++
			}
		}
	}
	return
}

func (m *Metrics) render(w io.Writer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	names := make([]string, 0, len(m.fams))
	for n := range m.fams {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		f := m.fams[n]
		if len(f.samples) == 0 {
			continue
		}
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", f.name, f.help, f.name, f.typ)
		for l, s := range f.samples {
			if l == "" {
				fmt.Fprintf(w, "%s %g\n", f.name, s.v)
			} else {
				fmt.Fprintf(w, "%s{%s} %g\n", f.name, l, s.v)
			}
		}
	}
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// lbl builds a label string from alternating names and values.
func lbl(kv ...string) string {
	var sb strings.Builder
	for i := 0; i+1 < len(kv); i += 2 {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(kv[i])
		sb.WriteString(`="`)
		sb.WriteString(labelEscaper.Replace(kv[i+1]))
		sb.WriteByte('"')
	}
	return sb.String()
}

func serveMetrics(addr string, m *Metrics) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		m.render(w)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	go func() {
		srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		logf("metrics server: %v", srv.Serve(ln))
	}()
	return nil
}
