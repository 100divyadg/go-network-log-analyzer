package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func netlog(stdin string, args ...string) (code int, stdout, stderr string) {
	var out, errs bytes.Buffer
	code = run(args, strings.NewReader(stdin), &out, &errs)
	return code, out.String(), errs.String()
}

func TestAllSampleFiles(t *testing.T) {
	code, out, errs := netlog("", "testdata/access.log", "testdata/firewall.log", "testdata/vpc.log")
	if code != 0 || errs != "" {
		t.Fatalf("code %d, stderr %q", code, errs)
	}
	for _, want := range []string{"access, firewall, vpc", "13 (10 events, 1 malformed, 2 ignored)", "TIMELINE"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestJSON(t *testing.T) {
	code, out, _ := netlog("", "-json", "-top", "1", "testdata/access.log")
	var r struct {
		Lines   int
		Alerts  []any
		Sources []struct {
			Addr   string
			Events int
		} `json:"top_sources"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || code != 0 {
		t.Fatal(code, err)
	}
	if r.Lines != 5 || r.Alerts == nil || len(r.Sources) != 1 || r.Sources[0].Addr != "192.0.2.1" || r.Sources[0].Events != 2 {
		t.Errorf("unexpected JSON:\n%s", out)
	}
}

func TestGzip(t *testing.T) {
	log, err := os.ReadFile("testdata/access.log")
	if err != nil {
		t.Fatal(err)
	}
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	w.Write(log)
	w.Close()

	code, got, _ := netlog(z.String())
	if _, want, _ := netlog(string(log)); code != 0 || got != want {
		t.Errorf("gzipped input: code %d, output\n%s", code, got)
	}
	name := filepath.Join(t.TempDir(), "cut.gz")
	if err := os.WriteFile(name, z.Bytes()[:z.Len()-6], 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := netlog("", name); code != 1 || !strings.Contains(errs, "unexpected EOF") {
		t.Errorf("cut-off gzip: code %d, stderr %q", code, errs)
	}
}

func TestErrors(t *testing.T) {
	for _, tc := range []struct {
		stdin string
		args  []string
		code  int
	}{
		{"", []string{"no-such-file"}, 1},
		{"what is this\n", nil, 1},
		{"", []string{"-format", "nope"}, 2},
		{"", []string{"-top", "0"}, 2},
		{"", []string{"-bogus"}, 2},
		{"", []string{"-h"}, 0},
	} {
		if code, _, errs := netlog(tc.stdin, tc.args...); code != tc.code || errs == "" {
			t.Errorf("%q: code %d, want %d; stderr %q", tc.args, code, tc.code, errs)
		}
	}
	// One bad file does not lose the good one.
	if code, out, _ := netlog("", "no-such-file", "testdata/vpc.log"); code != 1 || !strings.Contains(out, "3 events") {
		t.Errorf("code %d, output:\n%s", code, out)
	}
}

func TestControlCharactersAreEscaped(t *testing.T) {
	_, out, _ := netlog("192.0.2.1 - - [10/Oct/2026:13:55:36 +0000] \"GET /\x1b[31mred HTTP/1.1\" 200 1\n")
	if strings.Contains(out, "\x1b") || !strings.Contains(out, `/\x1b[31mred`) {
		t.Errorf("output: %q", out)
	}
}
