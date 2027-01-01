// Package report prints an analysis as text or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/100divyadg/go-network-log-analyzer/internal/analyzer"
)

// JSON writes r as indented JSON, with the long lists cut to top entries.
func JSON(w io.Writer, r *analyzer.Report, top int) error {
	c := *r
	c.Sources = first(r.Sources, top)
	c.Ports = first(r.Ports, top)
	c.Paths = first(r.Paths, top)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(&c)
}

// Text writes r for a person to read.
func Text(w io.Writer, r *analyzer.Report, top int) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	p := func(format string, args ...any) { fmt.Fprintf(tw, format, args...) }

	p("SUMMARY\n")
	p("  Format\t%s\n", strings.Join(r.Formats, ", "))
	p("  Lines\t%d (%d events, %d malformed, %d ignored)\n", r.Lines, r.Events, r.Malformed, r.Ignored)
	if r.First != nil {
		p("  Period\t%s to %s UTC\n", r.First.Format(time.DateTime), r.Last.Format(time.DateTime))
	}
	p("  Sources\t%d unique addresses\n", r.UniqueSources)
	p("  Traffic\t%s\n", size(r.Bytes))
	if r.Allowed+r.Denied > 0 {
		p("  Verdicts\t%d allowed, %d denied\n", r.Allowed, r.Denied)
	}

	p("\nALERTS (%d)\n", len(r.Alerts))
	if len(r.Alerts) == 0 {
		p("  none\n")
	}
	for _, a := range first(r.Alerts, 5*top) {
		who := a.Source
		if a.Time != nil {
			who = a.Time.Format(time.DateTime)
		}
		p("  %s\t%s\t%s\n", a.Kind, who, a.Detail)
	}
	if more := len(r.Alerts) - 5*top; more > 0 {
		p("  and %d more; raise -top or use -json to see them\n", more)
	}

	if len(r.Sources) > 0 {
		p("\nTOP SOURCES\n  address\tevents\ttraffic\tdenied\n")
		for _, s := range first(r.Sources, top) {
			p("  %s\t%d\t%s\t%d\n", s.Addr, s.Events, size(s.Bytes), s.Denied)
		}
	}
	counts := func(title string, l []analyzer.Count) {
		if len(l) == 0 {
			return
		}
		p("\n%s\n", title)
		for _, c := range first(l, top) {
			p("  %s\t%d\t%.1f%%\n", printable(c.Name), c.Count, 100*float64(c.Count)/float64(r.Events))
		}
	}
	counts("TOP DESTINATION PORTS", r.Ports)
	counts("PROTOCOLS", r.Protocols)
	counts("HTTP STATUS", r.Statuses)
	counts("TOP PATHS", r.Paths)
	timeline(p, r.Minutes)
	return tw.Flush()
}

var steps = []time.Duration{
	time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour,
	6 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 28 * 24 * time.Hour,
}

// timeline draws at most about 24 bars, so it picks a bar width to suit.
func timeline(p func(string, ...any), minutes []analyzer.Minute) {
	if len(minutes) < 2 {
		return
	}
	start, end := minutes[0].Start, minutes[len(minutes)-1].Start
	step := steps[len(steps)-1]
	for _, s := range steps {
		if end.Sub(start) < 24*s {
			step = s
			break
		}
	}
	for end.Sub(start) >= 24*step {
		step *= 2
	}

	origin := start.Truncate(step)
	bars := make([]int64, end.Sub(origin)/step+1)
	var peak int64
	for _, m := range minutes {
		i := m.Start.Sub(origin) / step
		bars[i] += m.Events
		peak = max(peak, bars[i])
	}
	p("\nTIMELINE (UTC, one bar per %s)\n", stepName(step))
	for i, n := range bars {
		at := origin.Add(time.Duration(i) * step).Format("2006-01-02 15:04")
		p("  %s\t%d\t%s\n", at, n, strings.Repeat("#", int((n*40+peak-1)/peak)))
	}
}

func first[T any](l []T, n int) []T { return l[:min(n, len(l))] }

// printable keeps text that came from a log, which an attacker may have
// written, from sending control sequences to the terminal.
func printable(s string) string {
	if r := []rune(s); len(r) > 80 {
		s = string(r[:77]) + "..."
	}
	var b strings.Builder
	for _, r := range s {
		if unicode.IsGraphic(r) {
			b.WriteRune(r)
		} else {
			b.WriteString(strings.Trim(strconv.QuoteRune(r), "'"))
		}
	}
	return b.String()
}

func stepName(d time.Duration) string {
	switch {
	case d >= 24*time.Hour:
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	return fmt.Sprintf("%dm", d/time.Minute)
}

func size(n int64) string {
	if n < 1000 {
		return fmt.Sprintf("%d B", n)
	}
	f, unit := float64(n), -1
	for f >= 1000 && unit < 5 {
		f /= 1000
		unit++
	}
	return fmt.Sprintf("%.1f %cB", f, "kMGTPE"[unit])
}
