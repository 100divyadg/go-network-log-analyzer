// Command loggen writes synthetic logs for demos and benchmarks.
//
// The same flags always produce the same output. Addresses come from the
// private and documentation ranges.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"time"
)

func main() {
	format := flag.String("format", "access", "access, firewall or vpc")
	lines := flag.Int("n", 100_000, "number of `lines`")
	sources := flag.Int("sources", 5000, "number of ordinary source addresses")
	seed := flag.Uint64("seed", 1, "random seed")
	flag.Parse()

	var write func(w *bufio.Writer, g *gen)
	switch *format {
	case "access":
		write = access
	case "firewall":
		write = firewall
	case "vpc":
		write = vpc
	default:
		fmt.Fprintln(os.Stderr, "loggen: unknown format", *format)
		os.Exit(2)
	}
	g := &gen{
		Rand:    rand.New(rand.NewPCG(*seed, 0)),
		sources: max(1, *sources),
	}
	w := bufio.NewWriterSize(os.Stdout, 1<<20)
	begin := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := range *lines {
		// Spread the lines evenly over one day.
		g.now = begin.Add(time.Duration(float64(i) / float64(*lines) * float64(24*time.Hour)))
		g.attack = g.IntN(50) == 0 // 2% of lines come from one attacker
		write(w, g)
	}
	if err := w.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, "loggen:", err)
		os.Exit(1)
	}
}

type gen struct {
	*rand.Rand
	sources int
	now     time.Time
	attack  bool
}

func (g *gen) source() string {
	if g.attack {
		return "203.0.113.66"
	}
	n := g.IntN(g.sources)
	return fmt.Sprintf("10.%d.%d.%d", n>>16&255, n>>8&255, n&255)
}

func pick[T any](g *gen, l []T) T { return l[g.IntN(len(l))] }

var (
	paths    = []string{"/", "/", "/", "/index.html", "/login", "/api/v1/items", "/api/v1/users", "/static/app.js", "/static/site.css", "/img/logo.png"}
	statuses = []int{200, 200, 200, 200, 200, 200, 200, 304, 302, 404, 500}
	agents   = []string{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36", "curl/8.5.0"}
	ports    = []int{443, 443, 443, 80, 53, 22, 8080, 5432}
)

func access(w *bufio.Writer, g *gen) {
	path, status := pick(g, paths), pick(g, statuses)
	if path == "/api/v1/items" {
		path = fmt.Sprintf("%s/%d?page=%d", path, g.IntN(2000), g.IntN(9))
	}
	if g.attack {
		path, status = "/login", 401
	}
	fmt.Fprintf(w, "%s - - [%s] \"GET %s HTTP/1.1\" %d %d \"-\" \"%s\"\n",
		g.source(), g.now.Format("02/Jan/2006:15:04:05 -0700"), path, status, g.IntN(50000), pick(g, agents))
}

func firewall(w *bufio.Writer, g *gen) {
	verdict, port := "ALLOW", pick(g, ports)
	if g.IntN(5) == 0 {
		verdict = "BLOCK"
	}
	if g.attack {
		verdict, port = "BLOCK", 1+g.IntN(1024)
	}
	fmt.Fprintf(w, "%s gw kernel: [%d.000000] [UFW %s] IN=eth0 OUT= MAC=00:00:5e:00:53:01:00:00:5e:00:53:02:08:00 SRC=%s DST=192.0.2.10 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=%d DF PROTO=TCP SPT=%d DPT=%d WINDOW=64240 RES=0x00 SYN URGP=0\n",
		g.now.Format("Jan _2 15:04:05"), g.now.Unix()%1_000_000, verdict, g.source(), g.IntN(65536), 32768+g.IntN(28000), port)
}

func vpc(w *bufio.Writer, g *gen) {
	action, port := "ACCEPT", pick(g, ports)
	if g.attack {
		action, port = "REJECT", 1+g.IntN(1024)
	}
	src, dst, sport := g.source(), "192.0.2.10", 32768+g.IntN(28000)
	if !g.attack && g.IntN(2) == 0 { // the server's half of the connection
		src, dst, sport, port = dst, src, port, sport
	}
	packets := 1 + g.IntN(40)
	fmt.Fprintf(w, "2 123456789012 eni-0a1b2c3d4e5f67890 %s %s %d %d 6 %d %d %d %d %s OK\n",
		src, dst, sport, port, packets, packets*(60+g.IntN(1400)), g.now.Unix(), g.now.Unix()+60, action)
}
