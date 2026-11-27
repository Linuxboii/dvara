# porta-dvara

A fast, concurrent TCP connect port scanner for the command line.

## The name

*porta* is Latin for "gate" or "door". *dvāra* (द्वार) is Sanskrit for "doorway"
or "gateway". A port is exactly that: a door into a host. The scanner walks the
doors and tells you which ones open.

## Features

- Concurrent connect scanning backed by a bounded worker pool
- Port ranges, lists, and a built-in nmap-style **top-100** preset
- IPv4 **CIDR expansion** (`10.0.0.0/28`) with network/broadcast trimming
- Per-connection **timeout** and an optional **rate limit** (connections/sec)
- **Banner grabbing** on open ports (nudges HTTP ports with a `HEAD` request)
- Well-known **service name** lookup for ~130 ports
- Aligned table output with optional ANSI color (`--no-color`, honours `NO_COLOR`)
- Machine-readable `--json` output
- Sensible exit codes (`0` = open ports found, `1` = none, `2` = usage error)

## Install

Requires Go 1.22 or newer.

```sh
go install github.com/Linuxboii/porta-dvara@latest
```

Or build from a clone:

```sh
git clone https://github.com/Linuxboii/porta-dvara
cd porta-dvara
go build -o porta-dvara .
```

## Usage

```
porta-dvara [flags] <target[,target...]>

  -p, --ports    Port spec: "80,443", "1-1024", "22,80,8000-8100" (default: top-100)
      --top100   Scan the 100 most common ports
  -w, --workers  Concurrent connections (default 200)
  -t, --timeout  Per-connection timeout, e.g. 1500ms, 2s (default 2s)
      --rate     Max new connections per second, 0 = unlimited (default 0)
      --banner   Attempt a banner grab on open ports
      --json     Emit results as JSON
      --no-color Disable ANSI color
  -h, --help     Show this help
```

### Examples

Scan the top 100 ports of a host:

```
$ porta-dvara --top100 scanme.nmap.org
porta-dvara: 1 host(s), 100 port(s) in 2.1s

  HOST               PORT    SERVICE          BANNER
  ----               ----    -------          ------
  scanme.nmap.org    22      ssh
  scanme.nmap.org    80      http

  2 open port(s)
```

Grab banners from specific ports:

```
$ porta-dvara -p 22,80 --banner scanme.nmap.org
porta-dvara: 1 host(s), 2 port(s) in 582ms

  HOST               PORT    SERVICE          BANNER
  ----               ----    -------          ------
  scanme.nmap.org    22      ssh              SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
  scanme.nmap.org    80      http             HTTP/1.1 200 OK

  2 open port(s)
```

Expand a CIDR block and emit JSON:

```
$ porta-dvara -p 80,443 --json 10.0.0.0/29
[
  {
    "host": "10.0.0.3",
    "port": 443,
    "open": true,
    "service": "https"
  }
]
```

## Authorized use only

Port scanning networks you do not own or administer may be unlawful and against
acceptable-use policies. Use porta-dvara **only on systems you own or are
explicitly authorized to test**. `scanme.nmap.org` is a host the Nmap project
provides specifically for scan testing.

## Testing

```sh
go test ./...
go vet ./...
```

## License

MIT - see [LICENSE](LICENSE).
