package analyzer

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// Thresholds says how much of something is suspicious. Zero selects the
// default and a negative value turns the check off.
type Thresholds struct {
	ScanPorts int64   // distinct destination ports from one source
	Denied    int64   // denied connections from one source
	AuthFails int64   // HTTP 401 and 403 responses to one source
	NotFound  int64   // HTTP 404 responses to one source
	Spike     float64 // a minute's events, as a multiple of the median minute
}

// DefaultThresholds are used for zero fields of Thresholds.
var DefaultThresholds = Thresholds{ScanPorts: 20, Denied: 100, AuthFails: 20, NotFound: 50, Spike: 10}

// A minute needs this many events before it can be a spike, so that quiet
// logs do not alert on a handful of lines.
const minSpikeEvents = 100

// Report is the result of an analysis. Lists are complete and sorted, largest
// first, with ties broken by name so that output does not vary between runs.
type Report struct {
	Formats   []string   `json:"formats"`
	Lines     int64      `json:"lines"`
	Events    int64      `json:"events"`
	Malformed int64      `json:"malformed"`
	Ignored   int64      `json:"ignored"`
	Bytes     int64      `json:"bytes"`
	Allowed   int64      `json:"allowed"`
	Denied    int64      `json:"denied"`
	First     *time.Time `json:"first,omitempty"`
	Last      *time.Time `json:"last,omitempty"`

	UniqueSources int      `json:"unique_sources"`
	UniquePaths   int      `json:"unique_paths"`
	Alerts        []Alert  `json:"alerts"`
	Sources       []Source `json:"top_sources"`
	Ports         []Count  `json:"top_ports"`
	Protocols     []Count  `json:"protocols"`
	Statuses      []Count  `json:"statuses"`
	Paths         []Count  `json:"top_paths"`
	Minutes       []Minute `json:"-"`
}

// Count is a named total.
type Count struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// Source is the activity of one source address.
type Source struct {
	Addr   netip.Addr `json:"addr"`
	Events int64      `json:"events"`
	Bytes  int64      `json:"bytes"`
	Denied int64      `json:"denied"`
}

// Minute is the number of events in one minute.
type Minute struct {
	Start  time.Time
	Events int64
}

// Alert is something worth a look. It is a lead, not proof of an attack.
type Alert struct {
	Kind   string     `json:"kind"`
	Source string     `json:"source,omitempty"`
	Time   *time.Time `json:"time,omitempty"`
	Count  int64      `json:"count"`
	Detail string     `json:"detail"`
}

// Alert kinds.
const (
	PortScan       = "port-scan"
	RepeatedDenied = "repeated-denied"
	AuthFailures   = "auth-failures"
	PathProbing    = "path-probing"
	TrafficSpike   = "traffic-spike"
)

func (s *stats) report(formats []string, t Thresholds) *Report {
	r := &Report{
		Formats: formats, Lines: s.lines, Events: s.events,
		Malformed: s.malformed, Ignored: s.ignored, Bytes: s.bytes,
		Allowed: s.allowed, Denied: s.denied,
		UniqueSources: len(s.sources), UniquePaths: len(s.paths),
	}
	if s.first != 0 {
		first, last := time.Unix(s.first, 0).UTC(), time.Unix(s.last, 0).UTC()
		r.First, r.Last = &first, &last
	}

	r.Sources = make([]Source, 0, len(s.sources))
	for a, src := range s.sources {
		r.Sources = append(r.Sources, Source{a, src.events, src.bytes, src.denied})
	}
	slices.SortFunc(r.Sources, func(a, b Source) int {
		return cmp.Or(cmp.Compare(b.Events, a.Events), a.Addr.Compare(b.Addr))
	})

	r.Ports = []Count{}
	for k, n := range s.dstPorts {
		r.Ports = append(r.Ports, Count{fmt.Sprintf("%d/%s", k.port, k.proto), n})
	}
	r.Protocols = []Count{}
	for k, n := range s.protos {
		r.Protocols = append(r.Protocols, Count{k, n})
	}
	r.Statuses = []Count{}
	for code, n := range s.statuses {
		if n > 0 {
			r.Statuses = append(r.Statuses, Count{fmt.Sprint(code), n})
		}
	}
	r.Paths = make([]Count, 0, len(s.paths))
	for k, n := range s.paths {
		r.Paths = append(r.Paths, Count{k, *n})
	}
	for _, l := range [][]Count{r.Ports, r.Protocols, r.Statuses, r.Paths} {
		slices.SortFunc(l, func(a, b Count) int {
			return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Name, b.Name))
		})
	}

	for m, n := range s.minutes {
		r.Minutes = append(r.Minutes, Minute{time.Unix(m*60, 0).UTC(), *n})
	}
	slices.SortFunc(r.Minutes, func(a, b Minute) int { return a.Start.Compare(b.Start) })

	r.Alerts = s.alerts(r.Minutes, t)
	return r
}

func (s *stats) alerts(minutes []Minute, t Thresholds) []Alert {
	d := DefaultThresholds
	t.ScanPorts = cmp.Or(t.ScanPorts, d.ScanPorts)
	t.Denied = cmp.Or(t.Denied, d.Denied)
	t.AuthFails = cmp.Or(t.AuthFails, d.AuthFails)
	t.NotFound = cmp.Or(t.NotFound, d.NotFound)
	t.Spike = cmp.Or(t.Spike, d.Spike)

	alerts := []Alert{}
	for addr, src := range s.sources {
		check := func(kind string, n, limit int64, detail string) {
			if limit > 0 && n >= limit {
				alerts = append(alerts, Alert{
					Kind: kind, Source: addr.String(), Count: n,
					Detail: fmt.Sprintf(detail, n),
				})
			}
		}
		check(PortScan, int64(src.ports.len()), t.ScanPorts, "tried %d different destination ports")
		check(RepeatedDenied, src.denied, t.Denied, "denied %d times by the firewall")
		check(AuthFailures, src.authFails, t.AuthFails, "got %d responses with status 401 or 403")
		check(PathProbing, src.notFound, t.NotFound, "got %d responses with status 404")
	}

	if t.Spike > 0 && len(minutes) > 0 {
		counts := make([]int64, len(minutes))
		for i, m := range minutes {
			counts[i] = m.Events
		}
		slices.Sort(counts)
		median := counts[len(counts)/2]
		for _, m := range minutes {
			if m.Events >= minSpikeEvents && float64(m.Events) >= t.Spike*float64(median) {
				alerts = append(alerts, Alert{
					Kind: TrafficSpike, Time: &m.Start, Count: m.Events,
					Detail: fmt.Sprintf("%d events in one minute, against a median of %d", m.Events, median),
				})
			}
		}
	}

	slices.SortFunc(alerts, func(a, b Alert) int {
		c := cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(b.Count, a.Count), cmp.Compare(a.Source, b.Source))
		if c == 0 && a.Time != nil && b.Time != nil {
			c = a.Time.Compare(*b.Time)
		}
		return c
	})
	return alerts
}
