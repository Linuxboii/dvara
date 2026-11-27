// Command porta-dvara is a concurrent TCP connect port scanner.
//
// Use only on systems you own or are explicitly authorized to test.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"flag"

	"github.com/Linuxboii/porta-dvara/scan"
)

const usage = `porta-dvara - concurrent TCP connect port scanner

Usage:
  porta-dvara [flags] <target[,target...]>

Targets may be hostnames, IPs, or IPv4 CIDR blocks (e.g. 10.0.0.0/28).

Flags:
  -p, --ports    Port spec: "80,443", "1-1024", "22,80,8000-8100" (default: top-100)
      --top100   Scan the 100 most common ports (default when no -p given)
  -w, --workers  Concurrent connections (default 200)
  -t, --timeout  Per-connection timeout, e.g. 1500ms, 2s (default 2s)
      --rate     Max new connections per second, 0 = unlimited (default 0)
      --banner   Attempt a banner grab on open ports
      --json     Emit results as JSON
      --no-color Disable ANSI color
  -h, --help     Show this help

Examples:
  porta-dvara --top100 scanme.nmap.org
  porta-dvara -p 1-1024 --banner 192.168.1.10
  porta-dvara -p 22,80,443 --json 10.0.0.0/29

Use only on systems you own or are explicitly authorized to test.
`

type options struct {
	ports   string
	top100  bool
	workers int
	timeout time.Duration
	rate    int
	banner  bool
	json    bool
	noColor bool
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("porta-dvara", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }

	var opt options
	fs.StringVar(&opt.ports, "p", "", "port spec")
	fs.StringVar(&opt.ports, "ports", "", "port spec")
	fs.BoolVar(&opt.top100, "top100", false, "scan top 100 ports")
	fs.IntVar(&opt.workers, "w", 200, "workers")
	fs.IntVar(&opt.workers, "workers", 200, "workers")
	fs.DurationVar(&opt.timeout, "t", 2*time.Second, "timeout")
	fs.DurationVar(&opt.timeout, "timeout", 2*time.Second, "timeout")
	fs.IntVar(&opt.rate, "rate", 0, "rate limit")
	fs.BoolVar(&opt.banner, "banner", false, "banner grab")
	fs.BoolVar(&opt.json, "json", false, "json output")
	fs.BoolVar(&opt.noColor, "no-color", false, "disable color")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}

	targets, err := scan.ExpandTargets(strings.Join(rest, ","))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	var ports []int
	if opt.ports == "" || opt.top100 {
		ports = scan.Top100
	} else {
		ports, err = scan.ParsePorts(opt.ports)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	start := time.Now()
	results := scan.Run(ctx, scan.Config{
		Targets: targets,
		Ports:   ports,
		Workers: opt.workers,
		Timeout: opt.timeout,
		Banner:  opt.banner,
		Rate:    opt.rate,
	})
	elapsed := time.Since(start)

	if opt.json {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if results == nil {
			results = []scan.Result{}
		}
		if err := enc.Encode(results); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
	} else {
		printTable(results, targets, len(ports), elapsed, opt.noColor)
	}

	if len(results) == 0 {
		return 1
	}
	return 0
}

func printTable(results []scan.Result, targets []string, nports int, elapsed time.Duration, noColor bool) {
	c := newColorizer(noColor)
	fmt.Printf("%s %d host(s), %d port(s) in %s\n\n",
		c.bold("porta-dvara:"), len(targets), nports, elapsed.Round(time.Millisecond))

	if len(results) == 0 {
		fmt.Println("  no open ports found")
		return
	}

	fmt.Printf("  %-18s %-7s %-16s %s\n", "HOST", "PORT", "SERVICE", "BANNER")
	fmt.Printf("  %-18s %-7s %-16s %s\n", "----", "----", "-------", "------")
	for _, r := range results {
		fmt.Printf("  %-18s %-7d %-16s %s\n",
			r.Host, r.Port, c.green(r.Service), r.Banner)
	}
	fmt.Printf("\n  %d open port(s)\n", len(results))
}

type colorizer struct{ enabled bool }

func newColorizer(noColor bool) colorizer {
	enabled := !noColor
	if os.Getenv("NO_COLOR") != "" {
		enabled = false
	}
	return colorizer{enabled: enabled}
}

func (c colorizer) wrap(code, s string) string {
	if !c.enabled {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (c colorizer) bold(s string) string  { return c.wrap("1", s) }
func (c colorizer) green(s string) string { return c.wrap("32", s) }
