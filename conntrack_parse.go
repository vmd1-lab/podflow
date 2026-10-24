package main

import (
	"encoding/binary"
	"net/netip"
)

// Netlink / ctnetlink constants (linux/netfilter/nfnetlink_conntrack.h).
const (
	nlmsgDone  = 3
	nlmsgError = 2

	ctNew    = 0 // IPCTNL_MSG_CT_NEW
	ctGet    = 1 // IPCTNL_MSG_CT_GET
	ctDelete = 2 // IPCTNL_MSG_CT_DELETE

	nlmFCreate = 0x400

	ctaTupleOrig    = 1
	ctaTupleReply   = 2
	ctaStatus       = 3
	ctaCountersOrig = 9
	ctaCountersRepl = 10
	ctaID           = 12
	ctaTimestamp    = 20

	ctaTupleIP    = 1
	ctaTupleProto = 2
	ctaIPv4Src    = 1
	ctaIPv4Dst    = 2
	ctaProtoNum   = 1
	ctaProtoSPort = 2
	ctaProtoDPort = 3

	ctaCountersPackets = 1
	ctaCountersBytes   = 2
	ctaTimestampStart  = 1
	ctaTimestampStop   = 2

	protoICMP = 1
	protoTCP  = 6
	protoUDP  = 17
)

// Tuple is one direction of a conntrack entry (IPv4 only).
type Tuple struct {
	Proto uint8
	Src   netip.Addr
	Dst   netip.Addr
	SPort uint16
	DPort uint16
}

// CTEntry is a decoded conntrack entry from an event or a dump.
type CTEntry struct {
	ID          uint32
	Orig        Tuple
	Reply       Tuple
	HasCounters bool
	OBytes      uint64
	OPkts       uint64
	RBytes      uint64
	RPkts       uint64
	Start       uint64 // ns since epoch, 0 when timestamps are off
	Stop        uint64
	Status      uint32
}

// CTEvent is a conntrack NEW or DESTROY event.
type CTEvent struct {
	Destroy bool
	Entry   CTEntry
}

var nativeEndian = binary.NativeEndian

// nlAttrs calls fn for each netlink attribute in buf. Nested/byteorder flags are stripped from the type.
func nlAttrs(buf []byte, fn func(typ uint16, val []byte)) {
	for len(buf) >= 4 {
		l := int(nativeEndian.Uint16(buf[0:2]))
		t := nativeEndian.Uint16(buf[2:4]) & 0x3fff
		if l < 4 || l > len(buf) {
			return
		}
		fn(t, buf[4:l])
		l = (l + 3) &^ 3
		if l >= len(buf) {
			return
		}
		buf = buf[l:]
	}
}

func parseTuple(buf []byte) Tuple {
	var t Tuple
	nlAttrs(buf, func(typ uint16, val []byte) {
		switch typ {
		case ctaTupleIP:
			nlAttrs(val, func(typ uint16, v []byte) {
				if len(v) != 4 {
					return
				}
				switch typ {
				case ctaIPv4Src:
					t.Src = netip.AddrFrom4([4]byte(v))
				case ctaIPv4Dst:
					t.Dst = netip.AddrFrom4([4]byte(v))
				}
			})
		case ctaTupleProto:
			nlAttrs(val, func(typ uint16, v []byte) {
				switch typ {
				case ctaProtoNum:
					if len(v) >= 1 {
						t.Proto = v[0]
					}
				case ctaProtoSPort:
					if len(v) >= 2 {
						t.SPort = binary.BigEndian.Uint16(v)
					}
				case ctaProtoDPort:
					if len(v) >= 2 {
						t.DPort = binary.BigEndian.Uint16(v)
					}
				}
			})
		}
	})
	return t
}

func parseCounters(buf []byte) (pkts, bytes uint64) {
	nlAttrs(buf, func(typ uint16, v []byte) {
		if len(v) != 8 {
			return
		}
		switch typ {
		case ctaCountersPackets:
			pkts = binary.BigEndian.Uint64(v)
		case ctaCountersBytes:
			bytes = binary.BigEndian.Uint64(v)
		}
	})
	return
}

// parseCT decodes the attributes of a ctnetlink message (the bytes after nlmsghdr + nfgenmsg).
func parseCT(attrs []byte) CTEntry {
	var e CTEntry
	nlAttrs(attrs, func(typ uint16, val []byte) {
		switch typ {
		case ctaTupleOrig:
			e.Orig = parseTuple(val)
		case ctaTupleReply:
			e.Reply = parseTuple(val)
		case ctaStatus:
			if len(val) == 4 {
				e.Status = binary.BigEndian.Uint32(val)
			}
		case ctaID:
			if len(val) == 4 {
				e.ID = binary.BigEndian.Uint32(val)
			}
		case ctaCountersOrig:
			e.OPkts, e.OBytes = parseCounters(val)
			e.HasCounters = true
		case ctaCountersRepl:
			e.RPkts, e.RBytes = parseCounters(val)
			e.HasCounters = true
		case ctaTimestamp:
			nlAttrs(val, func(typ uint16, v []byte) {
				if len(v) != 8 {
					return
				}
				switch typ {
				case ctaTimestampStart:
					e.Start = binary.BigEndian.Uint64(v)
				case ctaTimestampStop:
					e.Stop = binary.BigEndian.Uint64(v)
				}
			})
		}
	})
	return e
}

// nlMessages splits a netlink datagram into messages and calls fn with the message type, flags,
// nfgenmsg family and the attribute bytes. It stops early when fn returns false.
func nlMessages(buf []byte, fn func(typ, flags uint16, family byte, attrs []byte) bool) {
	for len(buf) >= 16 {
		l := int(nativeEndian.Uint32(buf[0:4]))
		if l < 16 || l > len(buf) {
			return
		}
		typ := nativeEndian.Uint16(buf[4:6])
		flags := nativeEndian.Uint16(buf[6:8])
		var family byte
		var attrs []byte
		if l >= 20 {
			family = buf[16]
			attrs = buf[20:l]
		}
		if !fn(typ, flags, family, attrs) {
			return
		}
		l = (l + 3) &^ 3
		if l >= len(buf) {
			return
		}
		buf = buf[l:]
	}
}
