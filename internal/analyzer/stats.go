// Package analyzer aggregates parsed records into statistics and alerts.
package analyzer

import (
	"math/bits"
	"net/netip"

	"github.com/100divyadg/go-network-log-analyzer/internal/parser"
)

// stats is the running total of one worker. Workers never share one, so it
// needs no locks; they are merged once at the end.
type stats struct {
	lines, events, malformed, ignored int64
	bytes, allowed, denied            int64
	first, last                       int64

	sources  map[netip.Addr]*source
	dstPorts map[portKey]int64
	protos   map[string]int64
	statuses [1000]int64
	paths    map[string]*int64
	minutes  map[int64]*int64

	// Logs are bursty, so the previous line's minute is usually right again.
	curMinute int64
	curCount  *int64
}

type portKey struct {
	proto string
	port  uint16
}

type source struct {
	events, bytes, denied, authFails, notFound int64

	ports portSet
}

func newStats() *stats {
	return &stats{
		sources:  make(map[netip.Addr]*source),
		dstPorts: make(map[portKey]int64),
		protos:   make(map[string]int64),
		paths:    make(map[string]*int64),
		minutes:  make(map[int64]*int64),
	}
}

func (s *stats) add(r *parser.Record) {
	s.events++
	s.bytes += r.Bytes
	s.protos[r.Proto]++

	src := s.source(r.Src)
	src.events++
	src.bytes += r.Bytes

	switch r.Action {
	case parser.ActionAllow:
		s.allowed++
	case parser.ActionDeny:
		s.denied++
		src.denied++
	}

	if r.DstPort != 0 && !isReply(r) {
		s.dstPorts[portKey{r.Proto, r.DstPort}]++
		src.ports.add(r.DstPort)
	}

	if r.Status != 0 {
		s.statuses[r.Status]++
		switch r.Status {
		case 401, 403:
			src.authFails++
		case 404:
			src.notFound++
		}
		if len(r.Path) > 0 {
			// Looking up with string(bytes) does not allocate; storing does.
			n := s.paths[string(r.Path)]
			if n == nil {
				n = new(int64)
				s.paths[string(r.Path)] = n
			}
			*n++
		}
	}

	if r.Time != 0 {
		if s.first == 0 || r.Time < s.first {
			s.first = r.Time
		}
		if r.Time > s.last {
			s.last = r.Time
		}
		m := r.Time / 60
		if s.curCount == nil || m != s.curMinute {
			s.curMinute, s.curCount = m, counter(s.minutes, m)
		}
		*s.curCount++
	}
}

// isReply guesses whether a flow is the answer half of a connection. Flow
// logs record both directions, and a busy server answering many clients on
// their ephemeral ports would otherwise look like a port scanner.
func isReply(r *parser.Record) bool {
	const ephemeral = 32768 // start of Linux's default range
	return r.Action != parser.ActionDeny && r.SrcPort != 0 &&
		r.SrcPort < ephemeral && r.DstPort >= ephemeral
}

func (s *stats) source(a netip.Addr) *source {
	src := s.sources[a]
	if src == nil {
		src = new(source)
		s.sources[a] = src
	}
	return src
}

func counter[K comparable](m map[K]*int64, k K) *int64 {
	n := m[k]
	if n == nil {
		n = new(int64)
		m[k] = n
	}
	return n
}

func (s *stats) merge(o *stats) {
	s.lines += o.lines
	s.events += o.events
	s.malformed += o.malformed
	s.ignored += o.ignored
	s.bytes += o.bytes
	s.allowed += o.allowed
	s.denied += o.denied
	if o.first != 0 && (s.first == 0 || o.first < s.first) {
		s.first = o.first
	}
	s.last = max(s.last, o.last)

	for a, from := range o.sources {
		to := s.source(a)
		to.events += from.events
		to.bytes += from.bytes
		to.denied += from.denied
		to.authFails += from.authFails
		to.notFound += from.notFound
		to.ports.merge(&from.ports)
	}
	for k, n := range o.dstPorts {
		s.dstPorts[k] += n
	}
	for k, n := range o.protos {
		s.protos[k] += n
	}
	for i, n := range o.statuses {
		s.statuses[i] += n
	}
	for k, n := range o.paths {
		*counter(s.paths, k) += *n
	}
	for k, n := range o.minutes {
		*counter(s.minutes, k) += *n
	}
}

// portSet holds distinct ports. Most sources touch a few, so it starts as a
// short list and becomes an 8 KiB bitmap only for the ones that touch many.
type portSet struct {
	few  []uint16
	many *[1024]uint64
}

func (p *portSet) add(port uint16) {
	if p.many != nil {
		p.many[port/64] |= 1 << (port % 64)
		return
	}
	for _, q := range p.few {
		if q == port {
			return
		}
	}
	if len(p.few) < 32 {
		p.few = append(p.few, port)
		return
	}
	p.many = new([1024]uint64)
	for _, q := range p.few {
		p.many[q/64] |= 1 << (q % 64)
	}
	p.few = nil
	p.add(port)
}

func (p *portSet) merge(o *portSet) {
	for _, port := range o.few {
		p.add(port)
	}
	if o.many == nil {
		return
	}
	if p.many == nil {
		p.many = new([1024]uint64)
		for _, q := range p.few {
			p.many[q/64] |= 1 << (q % 64)
		}
		p.few = nil
	}
	for i, w := range o.many {
		p.many[i] |= w
	}
}

func (p *portSet) len() int {
	if p.many == nil {
		return len(p.few)
	}
	n := 0
	for _, w := range p.many {
		n += bits.OnesCount64(w)
	}
	return n
}
