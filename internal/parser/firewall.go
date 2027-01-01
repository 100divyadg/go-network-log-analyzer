package parser

import (
	"bytes"
	"time"
)

// newFirewall reads Linux netfilter lines, as logged by iptables, nftables
// and UFW:
//
//	Jan  2 10:00:00 gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=... DST=... LEN=60 PROTO=TCP SPT=1 DPT=22
func newFirewall(now time.Time) Func {
	now = now.UTC()
	year, limit := now.Year(), now.Unix()+86400
	return func(line []byte, r *Record) Result {
		start := bytes.Index(line, []byte("SRC="))
		if start < 0 {
			return Malformed
		}
		r.Time = syslogTime(line, year, limit)
		r.Action = action(line[:start])

		rest := line[start:]
		var haveLen bool
		for len(rest) > 0 {
			var f []byte
			f, rest = nextField(rest)
			// ICMP errors quote the packet that caused them in brackets.
			// Those fields describe another packet.
			if len(f) > 0 && f[0] == '[' {
				break
			}
			key, val, found := bytes.Cut(f, []byte{'='})
			if !found {
				continue
			}
			ok := true
			var n int64
			switch string(key) {
			case "SRC":
				r.Src, ok = parseAddr(val)
			case "DST":
				r.Dst, ok = parseAddr(val)
			case "LEN":
				// UDP lines repeat LEN for the datagram. Keep the packet's.
				if !haveLen {
					r.Bytes, ok = parseUint(val, 1<<32)
					haveLen = true
				}
			case "SPT":
				n, ok = parseUint(val, 65535)
				r.SrcPort = uint16(n)
			case "DPT":
				n, ok = parseUint(val, 65535)
				r.DstPort = uint16(n)
			case "PROTO":
				r.Proto = netfilterProto(val)
			}
			if !ok {
				return Malformed
			}
		}
		if !r.Dst.IsValid() {
			return Malformed
		}
		return OK
	}
}

func netfilterProto(b []byte) string {
	switch string(b) {
	case "TCP":
		return "TCP"
	case "UDP":
		return "UDP"
	case "ICMP":
		return "ICMP"
	case "ICMPv6":
		return "ICMPv6"
	}
	if n, ok := parseUint(b, 255); ok {
		return protoName(n)
	}
	return "other"
}

// action reads the verdict out of the log prefix. The prefix is free text
// chosen by whoever wrote the rule, so this looks for the usual words.
func action(prefix []byte) Action {
	// Only look after the host name, which could contain anything.
	if i := bytes.Index(prefix, []byte("kernel:")); i >= 0 {
		prefix = prefix[i:]
	}
	for _, w := range denyWords {
		if containsFold(prefix, w) {
			return ActionDeny
		}
	}
	for _, w := range allowWords {
		if containsFold(prefix, w) {
			return ActionAllow
		}
	}
	return ActionNone
}

var (
	denyWords  = []string{"BLOCK", "DROP", "DENY", "DENIED", "REJECT"}
	allowWords = []string{"ALLOW", "ACCEPT"}
)

// containsFold reports whether b contains the upper-case word, ignoring case.
func containsFold(b []byte, word string) bool {
	for i := 0; i+len(word) <= len(b); i++ {
		j := 0
		for j < len(word) && b[i+j]&^0x20 == word[j] {
			j++
		}
		if j == len(word) {
			return true
		}
	}
	return false
}

// syslogTime reads "Jan  2 15:04:05" or an RFC 3339 timestamp, and returns 0
// if the line starts with neither. Classic timestamps are taken as UTC.
func syslogTime(b []byte, year int, limit int64) int64 {
	if len(b) >= 20 && b[4] == '-' && b[7] == '-' && b[10] == 'T' {
		y, ok1 := parseUint(b[0:4], 9999)
		m, ok2 := parseUint(b[5:7], 12)
		d, ok3 := parseUint(b[8:10], 31)
		hh, mm, ss, ok4 := clock(b[11:19])
		if !ok1 || !ok2 || !ok3 || !ok4 {
			return 0
		}
		t, ok := unix(int(y), int(m), int(d), hh, mm, ss)
		if !ok {
			return 0
		}
		stamp, _ := nextField(b)
		if i := bytes.IndexAny(stamp[19:], "+-"); i >= 0 {
			if off, ok := zone(stamp[19+i:]); ok {
				t -= off
			}
		}
		return t
	}
	if len(b) < 15 {
		return 0
	}
	day := b[4:6]
	if day[0] == ' ' {
		day = day[1:]
	}
	d, ok1 := parseUint(day, 31)
	hh, mm, ss, ok2 := clock(b[7:15])
	if !ok1 || !ok2 {
		return 0
	}
	t, ok := unix(year, month(b[0:3]), int(d), hh, mm, ss)
	if !ok {
		return 0
	}
	if t > limit { // a December line read in January
		t, _ = unix(year-1, month(b[0:3]), int(d), hh, mm, ss)
	}
	return t
}
