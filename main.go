// Command netlog summarises network logs and flags suspicious activity.
package main

import (
	"bufio"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/100divyadg/go-network-log-analyzer/internal/analyzer"
	"github.com/100divyadg/go-network-log-analyzer/internal/parser"
	"github.com/100divyadg/go-network-log-analyzer/internal/report"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run returns the exit code: 0 on success, 1 if any input failed, 2 for bad
// usage.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("netlog", flag.ContinueOnError)
	fs.SetOutput(stderr)
	d := analyzer.DefaultThresholds
	var (
		opts   analyzer.Options
		t      = &opts.Thresholds
		asJSON = fs.Bool("json", false, "print JSON instead of text")
		top    = fs.Int("top", 10, "how many `entries` to show in each list")
		stats  = fs.Bool("stats", false, "print the processing speed to stderr")
	)
	fs.StringVar(&opts.Format, "format", parser.Auto, "log `format`: auto, access, firewall or vpc")
	fs.IntVar(&opts.Workers, "workers", 0, "parallel parsers (default one per CPU)")
	fs.Int64Var(&t.ScanPorts, "scan-ports", d.ScanPorts, "alert when a source tries this many destination ports")
	fs.Int64Var(&t.Denied, "denied", d.Denied, "alert when a source is denied this many times")
	fs.Int64Var(&t.AuthFails, "auth-fails", d.AuthFails, "alert when a source gets this many 401 or 403 responses")
	fs.Int64Var(&t.NotFound, "not-found", d.NotFound, "alert when a source gets this many 404 responses")
	fs.Float64Var(&t.Spike, "spike", d.Spike, "alert when a minute has this many times the median minute's events")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: netlog [flags] [file ...]\n\n"+
			"Summarises access, firewall and VPC flow logs, plain or gzipped.\n"+
			"Reads standard input if no file is given, or for the file name \"-\".\n"+
			"Set an alert flag to -1 to turn that alert off.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *top < 1 {
		fmt.Fprintln(stderr, "netlog: -top must be at least 1")
		return 2
	}
	if opts.Format != parser.Auto {
		if _, err := parser.New(opts.Format, time.Now()); err != nil {
			fmt.Fprintln(stderr, "netlog:", err)
			return 2
		}
	}

	files := fs.Args()
	if len(files) == 0 {
		files = []string{"-"}
	}
	start := time.Now()
	a := analyzer.New(opts)
	code := 0
	var size int64
	for _, name := range files {
		n, err := readFile(a, name, stdin)
		size += n
		if err != nil {
			fmt.Fprintf(stderr, "netlog: %s: %v\n", name, err)
			code = 1
		}
	}
	r := a.Report()
	took := time.Since(start)
	if r.Lines == 0 && code != 0 {
		return code
	}

	write := report.Text
	if *asJSON {
		write = report.JSON
	}
	if err := write(stdout, r, *top); err != nil {
		fmt.Fprintln(stderr, "netlog:", err)
		return 1
	}
	if *stats {
		s := took.Seconds()
		fmt.Fprintf(stderr, "%d lines, %.1f MB in %.3fs (%.0f lines/s, %.0f MB/s)\n",
			r.Lines, float64(size)/1e6, s, float64(r.Lines)/s, float64(size)/1e6/s)
	}
	return code
}

// readFile analyses one input and returns its uncompressed size. Gzip is
// recognised by content, so it also works on standard input.
func readFile(a *analyzer.Analyzer, name string, stdin io.Reader) (int64, error) {
	in := stdin
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		in = f
	}
	br := bufio.NewReaderSize(in, 64<<10)
	c := &countingReader{r: br}
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return 0, err
		}
		c.r = zr
	}
	err := a.Read(c)
	return c.n, err
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
