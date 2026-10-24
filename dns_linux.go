//go:build linux

package main

import (
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// udpPort53SourceFilter is a classic BPF program for an AF_PACKET SOCK_DGRAM socket (packets start
// at the IP header): accept unfragmented IPv4 UDP packets whose source port is 53, i.e. DNS responses.
var udpPort53SourceFilter = []unix.SockFilter{
	{Code: 0x30, K: 9},                    // ldb [9]            ip protocol
	{Code: 0x15, Jt: 0, Jf: 5, K: 17},     // jeq #17            udp, else reject
	{Code: 0x28, K: 6},                    // ldh [6]            flags + fragment offset
	{Code: 0x45, Jt: 3, Jf: 0, K: 0x1fff}, // jset #0x1fff   fragment: reject
	{Code: 0xb1, K: 0},                    // ldxb 4*([0]&0xf)   ip header length
	{Code: 0x48, K: 0},                    // ldh [x+0]          udp source port
	{Code: 0x15, Jt: 1, Jf: 0, K: 53},     // jeq #53
	{Code: 0x06, K: 0},                    // ret #0             reject
	{Code: 0x06, K: 0xffff},               // ret #65535         accept
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// sniffDNS listens for DNS responses on every interface and feeds the cache. Pods resolve through
// CoreDNS (crossing cni0) while host-network pods use the node resolver (lo/eth0), so one socket on
// all interfaces with a kernel BPF filter is used. The same response can be seen on several
// interfaces; the cache update is idempotent.
func sniffDNS(cache *dnsCache) (func(), error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_IP)))
	if err != nil {
		return nil, err
	}
	prog := unix.SockFprog{Len: uint16(len(udpPort53SourceFilter)), Filter: &udpPort53SourceFilter[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog); err != nil {
		unix.Close(fd)
		return nil, err
	}
	tv := unix.NsecToTimeval(int64(time.Second))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	var closed atomic.Bool
	go func() {
		buf := make([]byte, 4096)
		for {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				if closed.Load() {
					return
				}
				if err == unix.EAGAIN || err == unix.EINTR {
					continue
				}
				logf("dns sniffer: %v", err)
				time.Sleep(time.Second)
				continue
			}
			pkt := buf[:n]
			if n < 28 {
				continue
			}
			ihl := int(pkt[0]&0x0f) * 4
			if ihl < 20 || n < ihl+8+12 {
				continue
			}
			answers, _ := parseDNSResponse(pkt[ihl+8:])
			now := time.Now()
			for _, a := range answers {
				cache.put(a, now)
			}
		}
	}()
	return func() { closed.Store(true); unix.Close(fd) }, nil
}
