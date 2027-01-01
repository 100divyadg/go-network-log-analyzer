package analyzer

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

var now = time.Date(2027, 1, 3, 0, 0, 0, 0, time.UTC)

func analyze(t *testing.T, o Options, in string) *Report {
	t.Helper()
	o.Now = now
	a := New(o)
	err := a.Read(strings.NewReader(in))
	r := a.Report()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func flow(src, dst string, sport, dport int, minute int, action string) string {
	start := 1796083200 + 60*minute
	return fmt.Sprintf("2 1 eni-1 %s %s %d %d 6 1 100 %d %d %s OK\n", src, dst, sport, dport, start, start+60, action)
}

func get(src string, status, minute int) string {
	return fmt.Sprintf("%s - - [01/Dec/2026:%02d:%02d:00 +0000] \"GET /p%d HTTP/1.1\" %d 10\n",
		src, minute/60, minute%60, minute, status)
}

func kinds(r *Report) string {
	var l []string
	for _, a := range r.Alerts {
		l = append(l, fmt.Sprintf("%s %s %d", a.Kind, a.Source, a.Count))
	}
	return strings.Join(l, "; ")
}

// However the input is cut up and shared out, the answer must be the same.
func TestResultDoesNotDependOnChunksOrWorkers(t *testing.T) {
	var b strings.Builder
	for i := range 3000 {
		b.WriteString(flow(fmt.Sprintf("10.0.%d.%d", i%7, i%50), "192.0.2.1", 40000, 1+i%300, i%90, []string{"ACCEPT", "REJECT"}[i%2]))
		if i%100 == 0 {
			b.WriteString("junk\n\n\r\n")
		}
	}
	in := strings.TrimSuffix(b.String(), "\n") // no newline at the end
	want := analyze(t, Options{Workers: 1}, in)
	if want.Lines != 3030 || want.Events != 3000 || want.Malformed != 30 || want.Bytes != 300000 || want.Denied != 1500 {
		t.Fatalf("unexpected totals: %+v", want)
	}
	for _, workers := range []int{1, 4} {
		for _, chunk := range []int{128, 1000, 4096} {
			if got := analyze(t, Options{Workers: workers, ChunkSize: chunk}, in); !reflect.DeepEqual(got, want) {
				t.Errorf("workers=%d chunk=%d gave a different report", workers, chunk)
			}
		}
	}
}

func TestShortReads(t *testing.T) {
	a := New(Options{ChunkSize: 100, Now: now})
	in := strings.Repeat(get("192.0.2.1", 200, 0), 50)
	if err := a.Read(iotest.OneByteReader(strings.NewReader(in))); err != nil {
		t.Fatal(err)
	}
	if r := a.Report(); r.Events != 50 {
		t.Errorf("%d events, want 50", r.Events)
	}
}

func TestLongLineIsSkipped(t *testing.T) {
	ok := get("192.0.2.1", 200, 0)
	for _, n := range []int{100, 255, 256, 257, 300, 512, 5000} {
		in := ok + strings.Repeat("x", n) + "\n" + ok + ok
		r := analyze(t, Options{ChunkSize: 256}, in)
		if r.Events != 3 || r.Malformed != 1 || r.Lines != 4 {
			t.Errorf("n=%d: %d events, %d malformed, %d lines", n, r.Events, r.Malformed, r.Lines)
		}
	}
}

func TestLeadingBlankChunks(t *testing.T) {
	r := analyze(t, Options{ChunkSize: 128}, strings.Repeat("\n", 1000)+get("192.0.2.1", 200, 0))
	if r.Events != 1 || r.Lines != 1 {
		t.Errorf("%d events in %d lines", r.Events, r.Lines)
	}
}

func TestEmptyInput(t *testing.T) {
	if r := analyze(t, Options{}, ""); r.Lines != 0 || r.First != nil || len(r.Alerts) != 0 {
		t.Errorf("unexpected report: %+v", r)
	}
}

func TestReadErrorKeepsWhatWasRead(t *testing.T) {
	for _, fail := range []error{io.ErrUnexpectedEOF, errors.New("disk on fire")} {
		a := New(Options{Now: now})
		err := a.Read(io.MultiReader(strings.NewReader(get("192.0.2.1", 200, 0)), iotest.ErrReader(fail)))
		if err != fail {
			t.Errorf("error %v, want %v", err, fail)
		}
		if r := a.Report(); r.Events != 1 {
			t.Errorf("%d events, want 1", r.Events)
		}
	}
}

func TestInputsWithDifferentFormats(t *testing.T) {
	a := New(Options{Now: now})
	for _, in := range []string{get("192.0.2.1", 200, 0), flow("192.0.2.1", "192.0.2.2", 40000, 80, 0, "ACCEPT")} {
		if err := a.Read(strings.NewReader(in)); err != nil {
			t.Fatal(err)
		}
	}
	r := a.Report()
	if fmt.Sprint(r.Formats) != "[access vpc]" || r.Events != 2 || r.UniqueSources != 1 {
		t.Errorf("unexpected report: %+v", r)
	}
}

func TestPortScan(t *testing.T) {
	scan := func(n int, action string) string {
		var b strings.Builder
		for p := range n {
			b.WriteString(flow("198.51.100.1", "192.0.2.1", 40000, 1+p, 0, action))
			b.WriteString(flow("198.51.100.1", "192.0.2.1", 40000, 1+p, 0, action)) // a retry is not a new port
		}
		return b.String()
	}
	if got := kinds(analyze(t, Options{}, scan(19, "ACCEPT"))); got != "" {
		t.Errorf("19 ports: %q", got)
	}
	if got := kinds(analyze(t, Options{}, scan(20, "ACCEPT"))); got != "port-scan 198.51.100.1 20" {
		t.Errorf("20 ports: %q", got)
	}
	off := Options{Thresholds: Thresholds{ScanPorts: -1}}
	if got := kinds(analyze(t, off, scan(50, "ACCEPT"))); got != "" {
		t.Errorf("check turned off: %q", got)
	}
}

func TestServerRepliesAreNotAPortScan(t *testing.T) {
	var b strings.Builder
	for p := range 500 {
		b.WriteString(flow("192.0.2.1", "198.51.100.1", 443, 40000+p, 0, "ACCEPT"))
	}
	r := analyze(t, Options{Thresholds: Thresholds{Spike: -1}}, b.String())
	if len(r.Alerts) != 0 || len(r.Ports) != 0 {
		t.Errorf("alerts %q, ports %v", kinds(r), r.Ports)
	}
}

func TestPerSourceAlerts(t *testing.T) {
	repeat := func(s string, n int) string { return strings.Repeat(s, n) }
	in := repeat(get("192.0.2.1", 401, 0), 15) + repeat(get("192.0.2.1", 403, 0), 5) +
		repeat(get("192.0.2.2", 401, 0), 19) +
		repeat(get("192.0.2.3", 404, 0), 50) + repeat(get("192.0.2.4", 404, 0), 49)
	off := Options{Thresholds: Thresholds{Spike: -1}}
	if got, want := kinds(analyze(t, off, in)), "auth-failures 192.0.2.1 20; path-probing 192.0.2.3 50"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	in = repeat(flow("192.0.2.1", "192.0.2.9", 40000, 22, 0, "REJECT"), 100) +
		repeat(flow("192.0.2.2", "192.0.2.9", 40000, 22, 0, "REJECT"), 99)
	if got, want := kinds(analyze(t, off, in)), "repeated-denied 192.0.2.1 100"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestSpike(t *testing.T) {
	var b strings.Builder
	for m := range 30 {
		n := 12
		if m == 17 {
			n = 120
		}
		b.WriteString(strings.Repeat(get("192.0.2.1", 200, m), n))
	}
	r := analyze(t, Options{}, b.String())
	if kinds(r) != "traffic-spike  120" || r.Alerts[0].Time.Minute() != 17 {
		t.Errorf("alerts %+v", r.Alerts)
	}
}

func TestPortSet(t *testing.T) {
	for _, sizes := range [][2]int{{3, 5}, {30, 30}, {100, 5}, {5, 100}, {100, 200}} {
		var a, b portSet
		want := map[uint16]bool{}
		for i := range sizes[0] {
			a.add(uint16(i * 7))
			want[uint16(i*7)] = true
		}
		for i := range sizes[1] {
			b.add(uint16(65535 - i*3))
			b.add(uint16(i * 7))
			want[uint16(65535-i*3)], want[uint16(i*7)] = true, true
		}
		a.merge(&b)
		if a.len() != len(want) {
			t.Errorf("sizes %v: %d ports, want %d", sizes, a.len(), len(want))
		}
	}
}

func BenchmarkAnalyze(b *testing.B) {
	var in bytes.Buffer
	for i := range 100_000 {
		in.WriteString(get(fmt.Sprintf("10.0.%d.%d", i%20, i%250), 200, i%1440))
	}
	b.SetBytes(int64(in.Len()))
	for b.Loop() {
		a := New(Options{Now: now})
		if err := a.Read(bytes.NewReader(in.Bytes())); err != nil {
			b.Fatal(err)
		}
		a.Report()
	}
}
