package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// dnsAnswer is one A record from a DNS response, tagged with the name the client asked for.
type dnsAnswer struct {
	Name string
	Addr netip.Addr
	TTL  uint32
}

var errDNS = errors.New("malformed dns message")

// readDNSName reads a (possibly compressed) name starting at off and returns it with the offset
// just after it in the original position.
func readDNSName(msg []byte, off int) (string, int, error) {
	var sb strings.Builder
	end := -1
	for hops := 0; ; {
		if off >= len(msg) {
			return "", 0, errDNS
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.ToLower(sb.String()), end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) {
				return "", 0, errDNS
			}
			if end < 0 {
				end = off + 2
			}
			off = (l&0x3f)<<8 | int(msg[off+1])
			if hops++; hops > 16 {
				return "", 0, errDNS
			}
		case l&0xc0 != 0:
			return "", 0, errDNS
		default:
			if off+1+l > len(msg) {
				return "", 0, errDNS
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			sb.Write(msg[off+1 : off+1+l])
			off += 1 + l
		}
	}
}

// parseDNSResponse extracts the A records of a successful response. Every address is named after the
// first question (the name the client asked for), not after the CNAME chain's target.
func parseDNSResponse(msg []byte) ([]dnsAnswer, error) {
	if len(msg) < 12 {
		return nil, errDNS
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 || flags&0xf != 0 {
		return nil, nil // not a response, or an error rcode
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	qname := ""
	for i := 0; i < qd; i++ {
		name, next, err := readDNSName(msg, off)
		if err != nil || next+4 > len(msg) {
			return nil, errDNS
		}
		if i == 0 {
			qname = name
		}
		off = next + 4
	}
	if qname == "" {
		return nil, nil
	}
	var out []dnsAnswer
	for i := 0; i < an; i++ {
		_, next, err := readDNSName(msg, off)
		if err != nil || next+10 > len(msg) {
			return out, errDNS
		}
		typ := binary.BigEndian.Uint16(msg[next : next+2])
		ttl := binary.BigEndian.Uint32(msg[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdata := next + 10
		if rdata+rdlen > len(msg) {
			return out, errDNS
		}
		if typ == 1 && rdlen == 4 {
			out = append(out, dnsAnswer{Name: qname, Addr: netip.AddrFrom4([4]byte(msg[rdata : rdata+4])), TTL: ttl})
		}
		off = rdata + rdlen
	}
	return out, nil
}

type dnsEntry struct {
	name   string
	expiry time.Time
}

// dnsCache maps IPs to the hostname most recently resolved to them, honouring the record TTL
// plus a grace period (connections outlive the TTL).
type dnsCache struct {
	mu      sync.RWMutex
	m       map[netip.Addr]dnsEntry
	max     int
	grace   time.Duration
	answers uint64
}

func newDNSCache(max int) *dnsCache {
	return &dnsCache{m: make(map[netip.Addr]dnsEntry), max: max, grace: 10 * time.Minute}
}

func (c *dnsCache) put(a dnsAnswer, now time.Time) {
	ttl := time.Duration(a.TTL) * time.Second
	if ttl < time.Minute {
		ttl = time.Minute
	}
	if ttl > 6*time.Hour {
		ttl = 6 * time.Hour
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.answers++
	if len(c.m) >= c.max {
		c.evictLocked(now)
	}
	c.m[a.Addr] = dnsEntry{name: a.Name, expiry: now.Add(ttl + c.grace)}
}

// evictLocked drops expired entries and, if the cache is still full, about a tenth of the rest.
func (c *dnsCache) evictLocked(now time.Time) {
	for k, v := range c.m {
		if now.After(v.expiry) {
			delete(c.m, k)
		}
	}
	for k := range c.m {
		if len(c.m) < c.max*9/10 {
			break
		}
		delete(c.m, k)
	}
}

func (c *dnsCache) lookup(a netip.Addr, now time.Time) string {
	c.mu.RLock()
	e, ok := c.m[a]
	c.mu.RUnlock()
	if !ok || now.After(e.expiry) {
		return ""
	}
	return e.name
}

func (c *dnsCache) size() (entries int, answers uint64) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.m), c.answers
}
