package analyzer

import (
	"bytes"
	"io"
	"runtime"
	"sync"
	"time"

	"github.com/100divyadg/go-network-log-analyzer/internal/parser"
)

// DefaultChunkSize is how much input a worker parses at a time. It is also
// the longest line accepted; longer ones count as malformed.
const DefaultChunkSize = 1 << 20

// Options configures an Analyzer. Zero values select the defaults.
type Options struct {
	Format     string // one of the parser formats; empty means detect per input
	Workers    int    // default: one per CPU
	ChunkSize  int
	Now        time.Time // used to infer the year of syslog timestamps
	Thresholds Thresholds
}

// Analyzer reads one or more logs and summarises them together.
//
// One goroutine reads the input in large chunks cut at line ends. Workers
// parse the chunks in parallel, each into its own stats.
type Analyzer struct {
	opts  Options
	jobs  chan job
	free  sync.Pool
	wg    sync.WaitGroup
	parts []*stats

	tooLong int64 // only touched by the reading goroutine
	formats []string
	once    sync.Once
	report  *Report
}

type job struct {
	buf   *[]byte
	n     int
	parse parser.Func
}

// New starts the workers. Call Report to stop them and get the result.
func New(opts Options) *Analyzer {
	if opts.Workers <= 0 {
		opts.Workers = runtime.GOMAXPROCS(0)
	}
	if opts.ChunkSize <= 0 {
		opts.ChunkSize = DefaultChunkSize
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	if opts.Format == "" {
		opts.Format = parser.Auto
	}
	a := &Analyzer{opts: opts, jobs: make(chan job, opts.Workers)}
	a.free.New = func() any {
		b := make([]byte, opts.ChunkSize)
		return &b
	}
	for range opts.Workers {
		s := newStats()
		a.parts = append(a.parts, s)
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			for j := range a.jobs {
				s.consume((*j.buf)[:j.n], j.parse)
				a.free.Put(j.buf)
			}
		}()
	}
	return a
}

func (s *stats) consume(data []byte, parse parser.Func) {
	for len(data) > 0 {
		var line []byte
		line, data, _ = bytes.Cut(data, []byte{'\n'})
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		s.lines++
		var r parser.Record
		switch parse(line, &r) {
		case parser.OK:
			s.add(&r)
		case parser.Ignored:
			s.ignored++
		default:
			s.malformed++
		}
	}
}

// Read analyses all of r. It may be called repeatedly, but not concurrently,
// and not after Report. What was read before an error still counts.
func (a *Analyzer) Read(r io.Reader) error {
	var parse parser.Func
	buf := a.free.Get().(*[]byte)
	have := 0           // bytes of buf in use
	discarding := false // inside a line that was too long

	submit := func(n int) error {
		if n == 0 {
			return nil
		}
		if parse == nil {
			format := a.opts.Format
			if format == parser.Auto {
				if len(bytes.TrimSpace((*buf)[:n])) == 0 {
					have = copy(*buf, (*buf)[n:have])
					return nil
				}
				var err error
				if format, err = parser.Detect((*buf)[:n], a.opts.Now); err != nil {
					return err
				}
			}
			var err error
			if parse, err = parser.New(format, a.opts.Now); err != nil {
				return err
			}
			a.noteFormat(format)
		}
		next := a.free.Get().(*[]byte)
		copy(*next, (*buf)[n:have])
		a.jobs <- job{buf, n, parse}
		buf, have = next, have-n
		return nil
	}

	for {
		n, err := fill(r, (*buf)[have:])
		have += n
		if discarding {
			i := bytes.IndexByte((*buf)[:have], '\n')
			if i < 0 {
				have = 0
			} else {
				have = copy(*buf, (*buf)[i+1:have])
				discarding = false
			}
		}
		if err != nil {
			// Whatever is left is the final line, with or without a newline.
			serr := submit(have)
			if err == io.EOF {
				return serr
			}
			return err
		}
		if have < len(*buf) { // dropped the tail of a long line; refill
			continue
		}
		cut := bytes.LastIndexByte((*buf)[:have], '\n') + 1
		if cut == 0 {
			a.tooLong++
			have, discarding = 0, true
			continue
		}
		if err := submit(cut); err != nil {
			return err
		}
	}
}

// fill reads until b is full. Unlike io.ReadFull it passes errors through, so
// a clean end stays distinct from the io.ErrUnexpectedEOF of a cut-off gzip.
func fill(r io.Reader, b []byte) (n int, err error) {
	for n < len(b) && err == nil {
		var m int
		m, err = r.Read(b[n:])
		n += m
	}
	return n, err
}

func (a *Analyzer) noteFormat(f string) {
	for _, g := range a.formats {
		if f == g {
			return
		}
	}
	a.formats = append(a.formats, f)
}

// Report waits for the workers and returns the combined result.
func (a *Analyzer) Report() *Report {
	a.once.Do(func() {
		close(a.jobs)
		a.wg.Wait()
		total := a.parts[0]
		for _, p := range a.parts[1:] {
			total.merge(p)
		}
		total.lines += a.tooLong
		total.malformed += a.tooLong
		a.report = total.report(a.formats, a.opts.Thresholds)
	})
	return a.report
}
