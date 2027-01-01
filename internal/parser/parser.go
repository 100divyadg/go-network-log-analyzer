// Package parser turns single log lines into Records.
//
// Parsers work on byte slices and avoid regular expressions, because parsing
// is where almost all of the run time goes.
package parser

import (
	"bytes"
	"fmt"
	"net/netip"
	"time"
)

// Action is what a firewall did with the traffic.
type Action uint8

const (
	ActionNone Action = iota // the log does not say, or is not a firewall log
	ActionAllow
	ActionDeny
)

// Record is one parsed log event. Fields that a format lacks stay zero.
type Record struct {
	Time     int64 // Unix seconds, 0 if unknown
	Src, Dst netip.Addr
	SrcPort  uint16
	DstPort  uint16
	Proto    string
	Bytes    int64
	Action   Action
	Status   uint16 // HTTP status
	Path     []byte // HTTP path without the query; aliases the input line
}

// Result says what became of a line.
type Result uint8

const (
	Malformed Result = iota
	OK
	Ignored // valid, but carries no event (a header, or a NODATA flow record)
)

// Func parses one line into r, which the caller has zeroed.
type Func func(line []byte, r *Record) Result

// Supported formats.
const (
	Auto     = "auto"
	Access   = "access"
	Firewall = "firewall"
	VPC      = "vpc"
)

var formats = []string{Access, Firewall, VPC}

// New returns the parser for a format. Classic syslog timestamps have no
// year, so now is used to infer one.
func New(format string, now time.Time) (Func, error) {
	switch format {
	case Access:
		return parseAccess, nil
	case Firewall:
		return newFirewall(now), nil
	case VPC:
		return parseVPC, nil
	}
	return nil, fmt.Errorf("unknown format %q (want auto, access, firewall or vpc)", format)
}

// Detect picks the format that parses the most of the first 200 lines.
func Detect(sample []byte, now time.Time) (string, error) {
	best, bestHits := "", 0
	for _, f := range formats {
		parse, _ := New(f, now)
		hits, rest := 0, sample
		for i := 0; i < 200 && len(rest) > 0; i++ {
			var line []byte
			line, rest, _ = bytes.Cut(rest, []byte{'\n'})
			var r Record
			if parse(bytes.TrimSpace(line), &r) != Malformed {
				hits++
			}
		}
		if hits > bestHits {
			best, bestHits = f, hits
		}
	}
	if best == "" {
		return "", fmt.Errorf("could not recognise the log format; set it with -format")
	}
	return best, nil
}

// nextField returns the text up to the next space, and what follows it.
func nextField(b []byte) (field, rest []byte) {
	for len(b) > 0 && b[0] == ' ' {
		b = b[1:]
	}
	if i := bytes.IndexByte(b, ' '); i >= 0 {
		return b[:i], b[i+1:]
	}
	return b, nil
}

func parseUint(b []byte, max int64) (int64, bool) {
	if len(b) == 0 || len(b) > 18 {
		return 0, false
	}
	var n int64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	return n, n <= max
}

// parseAddr has a fast path for IPv4, which avoids a string allocation.
func parseAddr(b []byte) (netip.Addr, bool) {
	var ip [4]byte
	octet, digits, n := 0, 0, 0
	for i := 0; i <= len(b); i++ {
		if i == len(b) || b[i] == '.' {
			if digits == 0 || octet > 3 {
				return parseAddrSlow(b)
			}
			ip[octet] = byte(n)
			octet, digits, n = octet+1, 0, 0
			continue
		}
		c := b[i]
		if c < '0' || c > '9' {
			return parseAddrSlow(b)
		}
		n = n*10 + int(c-'0')
		digits++
		if digits > 3 || n > 255 { // perhaps IPv6, as in "2001:db8::1"
			return parseAddrSlow(b)
		}
	}
	if octet != 4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4(ip), true
}

func parseAddrSlow(b []byte) (netip.Addr, bool) {
	if len(b) > 64 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(string(b))
	return a.Unmap(), err == nil
}

func month(b []byte) int {
	if len(b) != 3 {
		return 0
	}
	switch string(b) {
	case "Jan":
		return 1
	case "Feb":
		return 2
	case "Mar":
		return 3
	case "Apr":
		return 4
	case "May":
		return 5
	case "Jun":
		return 6
	case "Jul":
		return 7
	case "Aug":
		return 8
	case "Sep":
		return 9
	case "Oct":
		return 10
	case "Nov":
		return 11
	case "Dec":
		return 12
	}
	return 0
}

// unix converts a UTC calendar time to Unix seconds.
func unix(y, m, d, hh, mm, ss int) (int64, bool) {
	if m < 1 || m > 12 || d < 1 || d > 31 || hh > 23 || mm > 59 || ss > 60 {
		return 0, false
	}
	// Days from civil date, with the year starting in March.
	if m <= 2 {
		y--
		m += 12
	}
	days := 365*y + y/4 - y/100 + y/400 + (153*(m-3)+2)/5 + d - 1 - 719468
	return int64(days)*86400 + int64(hh*3600+mm*60+ss), true
}

// clock parses "15:04:05".
func clock(b []byte) (hh, mm, ss int, ok bool) {
	if len(b) != 8 || b[2] != ':' || b[5] != ':' {
		return 0, 0, 0, false
	}
	h, ok1 := parseUint(b[0:2], 23)
	m, ok2 := parseUint(b[3:5], 59)
	s, ok3 := parseUint(b[6:8], 60)
	return int(h), int(m), int(s), ok1 && ok2 && ok3
}

// zone parses "+0100" or "+01:00" into seconds east of UTC.
func zone(b []byte) (int64, bool) {
	if len(b) == 6 && b[3] == ':' {
		b = []byte{b[0], b[1], b[2], b[4], b[5]}
	}
	if len(b) != 5 || (b[0] != '+' && b[0] != '-') {
		return 0, false
	}
	h, ok1 := parseUint(b[1:3], 23)
	m, ok2 := parseUint(b[3:5], 59)
	off := h*3600 + m*60
	if b[0] == '-' {
		off = -off
	}
	return off, ok1 && ok2
}

func protoName(n int64) string {
	switch n {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 58:
		return "ICMPv6"
	}
	return "other"
}
