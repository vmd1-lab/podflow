//go:build linux

package main

import (
	"errors"
	"fmt"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	netlinkNetfilter     = 12
	nfnlSubsysCTNetlink  = 1
	nfnlgrpConntrackNew  = 1
	nfnlgrpConntrackDest = 3
)

// ctListener reads conntrack NEW/DESTROY events from the host network namespace.
type ctListener struct {
	fd        int
	overflows atomic.Uint64
	stopped   atomic.Bool
}

func newCTListener() (*ctListener, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, netlinkNetfilter)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	// SO_RCVBUFFORCE (needs CAP_NET_ADMIN) ignores net.core.rmem_max; the default buffer overflowed under load.
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 8<<20); err != nil {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 8<<20)
	}
	groups := uint32(1<<(nfnlgrpConntrackNew-1) | 1<<(nfnlgrpConntrackDest-1))
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("bind conntrack events: %w", err)
	}
	tv := unix.NsecToTimeval(int64(time.Second))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &ctListener{fd: fd}, nil
}

func (l *ctListener) close() { l.stopped.Store(true); unix.Close(l.fd) }

// run reads events until the process exits and sends them to out. overflow is signalled on lost
// whenever the kernel dropped events (ENOBUFS), so the caller can reconcile with a dump.
func (l *ctListener) run(out chan<- CTEvent, lost chan<- struct{}) {
	buf := make([]byte, 1<<20)
	for {
		n, _, err := unix.Recvfrom(l.fd, buf, 0)
		if err != nil {
			if l.stopped.Load() {
				return
			}
			switch {
			case errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EINTR):
				continue
			case errors.Is(err, syscall.ENOBUFS):
				l.overflows.Add(1)
				select {
				case lost <- struct{}{}:
				default:
				}
				continue
			}
			logf("conntrack event socket: %v", err)
			time.Sleep(time.Second)
			continue
		}
		nlMessages(buf[:n], func(typ, flags uint16, family byte, attrs []byte) bool {
			if family != unix.AF_INET || typ>>8 != nfnlSubsysCTNetlink {
				return true
			}
			switch typ & 0xff {
			case ctNew:
				if flags&nlmFCreate == 0 {
					return true
				}
				out <- CTEvent{Entry: parseCT(attrs)}
			case ctDelete:
				out <- CTEvent{Destroy: true, Entry: parseCT(attrs)}
			}
			return true
		})
	}
}

// dumpConntrack returns every IPv4 conntrack entry in the host network namespace.
func dumpConntrack() ([]CTEntry, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, netlinkNetfilter)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	tv := unix.NsecToTimeval(int64(10 * time.Second))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return nil, err
	}
	req := make([]byte, 20)
	nativeEndian.PutUint32(req[0:4], 20)
	nativeEndian.PutUint16(req[4:6], nfnlSubsysCTNetlink<<8|ctGet)
	nativeEndian.PutUint16(req[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	nativeEndian.PutUint32(req[8:12], 1)
	req[16] = unix.AF_INET
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}

	var entries []CTEntry
	buf := make([]byte, 1<<20)
	for done := false; !done; {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return entries, err
		}
		nlMessages(buf[:n], func(typ, flags uint16, family byte, attrs []byte) bool {
			if typ == nlmsgDone || typ == nlmsgError {
				done = true
				return false
			}
			entries = append(entries, parseCT(attrs))
			return true
		})
	}
	return entries, nil
}
