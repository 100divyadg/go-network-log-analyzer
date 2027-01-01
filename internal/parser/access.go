package parser

import "bytes"

// parseAccess reads the Common and Combined Log Formats used by nginx and
// Apache:
//
//	203.0.113.9 - - [10/Oct/2026:13:55:36 +0000] "GET /a HTTP/1.1" 200 2326 "-" "curl"
func parseAccess(line []byte, r *Record) Result {
	host, rest := nextField(line)
	var ok bool
	if r.Src, ok = parseAddr(host); !ok {
		return Malformed
	}
	// The user name may contain spaces, so look for the timestamp instead of
	// counting fields.
	i := bytes.IndexByte(rest, '[')
	// dd/Mon/yyyy:hh:mm:ss +zzzz]
	if i < 0 || len(rest) < i+28 || rest[i+27] != ']' {
		return Malformed
	}
	if r.Time, ok = accessTime(rest[i+1 : i+27]); !ok {
		return Malformed
	}
	rest = rest[i+28:]

	q := bytes.IndexByte(rest, '"')
	if q < 0 {
		return Malformed
	}
	rest = rest[q+1:]
	end := closingQuote(rest)
	if end < 0 {
		return Malformed
	}
	request := rest[:end]
	rest = rest[end+1:]

	status, rest := nextField(rest)
	size, _ := nextField(rest)
	n, ok := parseUint(status, 999)
	if !ok || n < 100 {
		return Malformed
	}
	r.Status = uint16(n)
	if len(size) != 1 || size[0] != '-' {
		if r.Bytes, ok = parseUint(size, 1<<62); !ok {
			return Malformed
		}
	}

	// A garbage request, such as TLS sent to a plain HTTP port, is still a
	// real event. It just has no path.
	_, target := nextField(request)
	path, _ := nextField(target)
	if j := bytes.IndexByte(path, '?'); j >= 0 {
		path = path[:j]
	}
	r.Path = path
	r.Proto = "HTTP"
	return OK
}

// closingQuote finds the next quote that a backslash does not escape.
func closingQuote(b []byte) int {
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

func accessTime(b []byte) (int64, bool) {
	if b[2] != '/' || b[6] != '/' || b[11] != ':' || b[20] != ' ' {
		return 0, false
	}
	d, ok1 := parseUint(b[0:2], 31)
	y, ok2 := parseUint(b[7:11], 9999)
	hh, mm, ss, ok3 := clock(b[12:20])
	off, ok4 := zone(b[21:26])
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return 0, false
	}
	t, ok := unix(int(y), month(b[3:6]), int(d), hh, mm, ss)
	return t - off, ok
}
