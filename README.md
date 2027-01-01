# Go Network Log Analyzer

`netlog` reads network logs, summarises the traffic and flags suspicious
activity such as port scans and password guessing. It uses only the Go standard
library, streams its input, and parses on all CPU cores.

On a 4-core cloud machine it processes **100,000 lines in under 0.06 seconds** and
**5 million lines in 0.6 to 1.8 seconds**, using about 50 MB of memory. See
[Performance](#performance).

## Quick start

You need Go 1.24 or later.

```sh
git clone https://github.com/100divyadg/go-network-log-analyzer
cd go-network-log-analyzer
go build -o netlog .

./netlog testdata/firewall.log            # a file
./netlog access.log access.log.1.gz       # several, gzipped or not
journalctl -k | ./netlog -format firewall # standard input
./netlog -json access.log                 # JSON, for scripts
```

To try it on a bigger log, generate one:

```sh
go run ./cmd/loggen -format firewall -n 100000 | ./netlog -top 3
```

```text
ALERTS (2)
  port-scan        203.0.113.66  tried ... different destination ports
  repeated-denied  203.0.113.66  denied ... times by the firewall
```

## Supported logs

The format is detected for each input, or you can set it with `-format`.

| `-format` | Logs |
| --- | --- |
| `access` | nginx and Apache access logs, Common or Combined format |
| `firewall` | Linux firewall logs from iptables, nftables or UFW |
| `vpc` | AWS VPC Flow Logs, version 2 in the default field order |

The report covers top sources, destination ports, protocols, HTTP statuses, top
paths, allowed and denied traffic, and a timeline.

## Alerts

| Alert | Raised when | Flag | Default |
| --- | --- | --- | --- |
| `port-scan` | one source tries many destination ports | `-scan-ports` | 20 |
| `repeated-denied` | the firewall denies one source many times | `-denied` | 100 |
| `auth-failures` | one source gets many 401 or 403 responses | `-auth-fails` | 20 |
| `path-probing` | one source gets many 404 responses | `-not-found` | 50 |
| `traffic-spike` | a minute has many times the median minute's events | `-spike` | 10 |

Set a flag to `-1` to turn that alert off. Counts cover the whole input, not a
time window, so raise the thresholds for logs that span many days. An alert is a
lead to look into, not proof of an attack.

## Performance

Measured on 4 cores of an Intel Xeon at 2.30 GHz with Go 1.27, using logs made by
`loggen` with about 5,000 source addresses. Files were already in the disk cache.
Each time is the slowest of three runs.

| Log | 100,000 lines | 5 million lines | Speed at 5 million |
| --- | --- | --- | --- |
| `access` | 0.03 s (14 MB) | 0.72 s (702 MB) | 7.0 million lines/s |
| `firewall` | 0.05 s (25 MB) | 1.73 s (1,248 MB) | 2.9 million lines/s |
| `vpc` | 0.03 s (11 MB) | 0.80 s (556 MB) | 6.3 million lines/s |

With `-workers 1`, the same 5 million lines took 1.6, 4.8 and 2.0 seconds.

Memory peaked at 45 to 51 MB. It does not grow with file size, but it does grow
with the number of distinct addresses and paths. A slow disk or a gzipped file
will be slower than these figures.

Measure your own logs with `./netlog -stats yourfile.log`.

## How it works

```text
reader ── 1 MB chunks, cut at line ends ──> workers ── own totals ──> merge ──> report
```

One goroutine reads, and one worker per core parses. Each worker keeps its own
totals, so there are no locks while parsing, and the totals are merged at the end.
The parsers work on bytes directly instead of using regular expressions.

| Path | Contents |
| --- | --- |
| `main.go` | command line |
| `internal/parser` | one parser per log format, and format detection |
| `internal/analyzer` | parallel pipeline, totals and alerts |
| `internal/report` | text and JSON output |
| `cmd/loggen` | synthetic log generator |

## Limitations

- Classic syslog timestamps have no year or time zone. The most recent possible
  year and UTC are assumed.
- Access logs must start with an IP address, not a host name.
- Lines over 1 MB, and lines that do not match the format, are counted as
  malformed and skipped.
- In flow logs, accepted traffic from a port below 32768 to one at or above it is
  treated as a server's reply, and left out of port counts and scan detection.

## Development

```sh
go test -race ./...
go test ./... -run '^$' -bench .
go test ./internal/parser -run '^$' -fuzz FuzzParsers -fuzztime 30s
```
