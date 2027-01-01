package parser

import (
	"bytes"
	"net/netip"
	"os"
	"testing"
	"time"
)

var now = time.Date(2027, 1, 3, 0, 0, 0, 0, time.UTC)

func lines(t testing.TB, name string) [][]byte {
	t.Helper()
	b, err := os.ReadFile("../../testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Split(bytes.TrimSpace(b), []byte{'\n'})
}

type want struct {
	result       Result
	time         string
	src, dst     string
	sport, dport uint16
	proto        string
	bytes        int64
	action       Action
	status       uint16
	path         string
}

func check(t *testing.T, format, file string, wants []want) {
	t.Helper()
	parse, err := New(format, now)
	if err != nil {
		t.Fatal(err)
	}
	in := lines(t, file)
	if len(in) != len(wants) {
		t.Fatalf("%d lines, want %d", len(in), len(wants))
	}
	for i, w := range wants {
		var r Record
		if got := parse(in[i], &r); got != w.result {
			t.Errorf("line %d: result %d, want %d", i+1, got, w.result)
			continue
		}
		if w.result != OK {
			continue
		}
		addr := func(s string) netip.Addr {
			if s == "" {
				return netip.Addr{}
			}
			return netip.MustParseAddr(s)
		}
		at, err := time.Parse(time.RFC3339, w.time)
		if err != nil {
			t.Fatal(err)
		}
		if r.Time != at.Unix() {
			t.Errorf("line %d: time %v, want %v", i+1, time.Unix(r.Time, 0).UTC(), at)
		}
		got := want{OK, w.time, w.src, w.dst, r.SrcPort, r.DstPort, r.Proto, r.Bytes, r.Action, r.Status, string(r.Path)}
		if got != w || r.Src != addr(w.src) || r.Dst != addr(w.dst) {
			t.Errorf("line %d:\n got %+v\nwant %+v", i+1, r, w)
		}
	}
}

func TestAccess(t *testing.T) {
	check(t, Access, "access.log", []want{
		{result: OK, time: "2026-10-10T13:55:36Z", src: "192.0.2.1", proto: "HTTP", bytes: 2326, status: 200, path: "/index.html"},
		{result: OK, time: "2026-10-10T13:55:40Z", src: "192.0.2.1", proto: "HTTP", bytes: 100, status: 200, path: `/a\"b`},
		{result: OK, time: "2026-10-10T13:56:00Z", src: "2001:db8::1", proto: "HTTP", status: 401, path: "/login"},
		{result: OK, time: "2026-10-10T13:57:00Z", src: "192.0.2.9", proto: "HTTP", bytes: 150, status: 400},
		{result: Malformed},
	})
}

func TestFirewall(t *testing.T) {
	check(t, Firewall, "firewall.log", []want{
		{result: OK, time: "2027-01-02T10:00:00Z", src: "198.51.100.7", dst: "192.0.2.10", sport: 40000, dport: 22, proto: "TCP", bytes: 60, action: ActionDeny},
		{result: OK, time: "2026-12-31T22:30:00Z", src: "198.51.100.8", dst: "192.0.2.10", sport: 40001, dport: 53, proto: "UDP", bytes: 78, action: ActionAllow},
		// The year is inferred, and the quoted inner packet is not used.
		{result: OK, time: "2026-12-31T09:00:00Z", src: "198.51.100.9", dst: "192.0.2.10", proto: "ICMP", bytes: 88, action: ActionDeny},
	})
}

func TestVPC(t *testing.T) {
	check(t, VPC, "vpc.log", []want{
		{result: Ignored},
		{result: OK, time: "2026-12-01T00:00:00Z", src: "198.51.100.7", dst: "192.0.2.10", sport: 40000, dport: 443, proto: "TCP", bytes: 5000, action: ActionAllow},
		{result: OK, time: "2026-12-01T00:00:00Z", src: "192.0.2.10", dst: "198.51.100.7", sport: 443, dport: 40000, proto: "TCP", bytes: 9000, action: ActionAllow},
		{result: OK, time: "2026-12-01T00:01:40Z", src: "198.51.100.9", dst: "192.0.2.10", sport: 40000, dport: 3389, proto: "TCP", bytes: 40, action: ActionDeny},
		{result: Ignored},
	})
}

func TestDetect(t *testing.T) {
	for _, f := range formats {
		sample := bytes.Join(lines(t, f+".log"), []byte{'\n'})
		if got, err := Detect(sample, now); got != f || err != nil {
			t.Errorf("Detect(%s) = %q, %v", f, got, err)
		}
	}
	if got, err := Detect([]byte("hello\nworld\n"), now); err == nil {
		t.Errorf("Detect(junk) = %q, want an error", got)
	}
}

func TestAddr(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "255.255.255.255", "10.1.2.3", "::1", "2001:db8::ff", "::ffff:10.0.0.1"} {
		if got, ok := parseAddr([]byte(s)); !ok || got != netip.MustParseAddr(s).Unmap() {
			t.Errorf("parseAddr(%q) = %v, %v", s, got, ok)
		}
	}
	for _, s := range []string{"", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1..2.3", "1.2.3.", "host", "1.2.3.4x"} {
		if got, ok := parseAddr([]byte(s)); ok {
			t.Errorf("parseAddr(%q) = %v, want failure", s, got)
		}
	}
}

func TestUnixMatchesTimePackage(t *testing.T) {
	for at := time.Date(1970, 1, 1, 1, 2, 3, 0, time.UTC); at.Year() < 2110; at = at.Add(23 * time.Hour) {
		got, ok := unix(at.Year(), int(at.Month()), at.Day(), at.Hour(), at.Minute(), at.Second())
		if !ok || got != at.Unix() {
			t.Fatalf("unix(%v) = %d, want %d", at, got, at.Unix())
		}
	}
}

// Logs hold whatever strangers send, so no input may panic.
func FuzzParsers(f *testing.F) {
	for _, format := range formats {
		for _, l := range lines(f, format+".log") {
			f.Add(l)
		}
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		for _, format := range formats {
			parse, _ := New(format, now)
			var r Record
			if parse(line, &r) == OK && (!r.Src.IsValid() || r.Status > 999 || r.Bytes < 0) {
				t.Errorf("%s accepted %q as %+v", format, line, r)
			}
		}
	})
}

func BenchmarkParse(b *testing.B) {
	for _, format := range formats {
		b.Run(format, func(b *testing.B) {
			parse, _ := New(format, now)
			line := lines(b, format+".log")[1]
			b.SetBytes(int64(len(line) + 1))
			b.ReportAllocs()
			for b.Loop() {
				var r Record
				if parse(line, &r) != OK {
					b.Fatal("line did not parse")
				}
			}
		})
	}
}
