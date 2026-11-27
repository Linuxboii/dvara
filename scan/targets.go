package scan

import (
	"fmt"
	"net"
	"strings"
)

// ExpandTargets turns a comma-separated list of hosts into concrete target
// hosts. Each item may be a hostname, a single IP, or an IPv4 CIDR block
// ("192.168.1.0/30"). For CIDR blocks the network and broadcast addresses are
// dropped when the block is larger than a /31.
func ExpandTargets(spec string) ([]string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("empty target specification")
	}

	var out []string
	seen := make(map[string]struct{})
	add := func(h string) {
		if _, ok := seen[h]; ok {
			return
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}

	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			hosts, err := expandCIDR(item)
			if err != nil {
				return nil, err
			}
			for _, h := range hosts {
				add(h)
			}
			continue
		}
		add(item)
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("no valid targets in %q", spec)
	}
	return out, nil
}

func expandCIDR(cidr string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("only IPv4 CIDR blocks are supported: %q", cidr)
	}

	ones, bits := ipnet.Mask.Size()
	var hosts []string
	for cur := ip.Mask(ipnet.Mask).To4(); ipnet.Contains(cur); cur = nextIP(cur) {
		hosts = append(hosts, cur.String())
	}

	// Drop network and broadcast for blocks wider than /31.
	if bits-ones >= 2 && len(hosts) >= 2 {
		hosts = hosts[1 : len(hosts)-1]
	}
	return hosts, nil
}

// nextIP returns a fresh copy of ip incremented by one.
func nextIP(ip net.IP) net.IP {
	out := make(net.IP, len(ip))
	copy(out, ip)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			break
		}
	}
	return out
}
