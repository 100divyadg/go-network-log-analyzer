package parser

// parseVPC reads AWS VPC Flow Logs in the default (version 2) field order:
//
//	version account-id interface-id srcaddr dstaddr srcport dstport protocol
//	packets bytes start end action log-status
func parseVPC(line []byte, r *Record) Result {
	var f [14][]byte
	rest := line
	for i := range f {
		if f[i], rest = nextField(rest); len(f[i]) == 0 {
			return Malformed
		}
	}
	if string(f[0]) == "version" {
		return Ignored
	}
	if s := string(f[13]); s == "NODATA" || s == "SKIPDATA" {
		return Ignored
	}
	if string(f[0]) != "2" {
		return Malformed
	}
	var ok [8]bool
	var sport, dport, proto int64
	r.Src, ok[0] = parseAddr(f[3])
	r.Dst, ok[1] = parseAddr(f[4])
	sport, ok[2] = parseUint(f[5], 65535)
	dport, ok[3] = parseUint(f[6], 65535)
	proto, ok[4] = parseUint(f[7], 255)
	r.Bytes, ok[5] = parseUint(f[9], 1<<62)
	r.Time, ok[6] = parseUint(f[10], 1<<40)
	switch string(f[12]) {
	case "ACCEPT":
		r.Action, ok[7] = ActionAllow, true
	case "REJECT":
		r.Action, ok[7] = ActionDeny, true
	}
	if ok != [8]bool{true, true, true, true, true, true, true, true} {
		return Malformed
	}
	r.SrcPort, r.DstPort, r.Proto = uint16(sport), uint16(dport), protoName(proto)
	return OK
}
