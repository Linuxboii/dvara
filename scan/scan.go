// Package scan implements a concurrent TCP connect scanner together with the
// pure helpers (port/target parsing, service lookup) that back the CLI.
package scan

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Result describes the outcome of probing a single host:port pair.
type Result struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Open    bool   `json:"open"`
	Service string `json:"service"`
	Banner  string `json:"banner,omitempty"`
}

// Config controls a scan run.
type Config struct {
	Targets []string      // expanded host list
	Ports   []int         // port list
	Workers int           // concurrent dialers
	Timeout time.Duration // per-connection timeout
	Banner  bool          // attempt a banner grab on open ports
	Rate    int           // max new connections per second (0 = unlimited)
}

type job struct {
	host string
	port int
}

// Run scans every target/port pair and returns only the open results, sorted
// by host then port. The provided context can cancel an in-flight scan.
func Run(ctx context.Context, cfg Config) []Result {
	if cfg.Workers < 1 {
		cfg.Workers = 1
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}

	jobs := make(chan job)
	results := make(chan Result)

	// Optional rate limiter shared across workers.
	var ticker *time.Ticker
	if cfg.Rate > 0 {
		ticker = time.NewTicker(time.Second / time.Duration(cfg.Rate))
		defer ticker.Stop()
	}

	var wg sync.WaitGroup
	for i := 0; i < cfg.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ticker != nil {
					select {
					case <-ticker.C:
					case <-ctx.Done():
						return
					}
				}
				select {
				case <-ctx.Done():
					return
				default:
				}
				results <- probe(ctx, j.host, j.port, cfg.Timeout, cfg.Banner)
			}
		}()
	}

	// Feed jobs.
	go func() {
		defer close(jobs)
		for _, h := range cfg.Targets {
			for _, p := range cfg.Ports {
				select {
				case jobs <- job{host: h, port: p}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	var open []Result
	for r := range results {
		if r.Open {
			open = append(open, r)
		}
	}

	sort.Slice(open, func(i, j int) bool {
		if open[i].Host != open[j].Host {
			return open[i].Host < open[j].Host
		}
		return open[i].Port < open[j].Port
	})
	return open
}

func probe(ctx context.Context, host string, port int, timeout time.Duration, grab bool) Result {
	res := Result{Host: host, Port: port, Service: ServiceName(port)}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return res
	}
	defer conn.Close()
	res.Open = true

	if grab {
		res.Banner = grabBanner(conn, port, timeout)
	}
	return res
}

// grabBanner reads a short banner from an open connection. For silent
// protocols (notably HTTP) it first nudges the server with a minimal request.
func grabBanner(conn net.Conn, port int, timeout time.Duration) string {
	_ = conn.SetDeadline(time.Now().Add(timeout))

	switch port {
	case 80, 8080, 8000, 8008, 8888, 591:
		_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n"))
	}

	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ""
	}
	return sanitizeBanner(string(buf[:n]))
}

func sanitizeBanner(s string) string {
	s = strings.TrimSpace(s)
	// Keep the first non-empty line only.
	if idx := strings.IndexAny(s, "\r\n"); idx >= 0 {
		s = s[:idx]
	}
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}
