//go:build linux

package tun

import (
	"net/netip"
	"os/exec"
	"sort"
	"strings"

	E "github.com/metacubex/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

// Follow only DNS virtual services, so unrelated DNAT listeners and stale
// endpoint chains cannot cause ordinary workloads to bypass DNS hijacking.
func parseIPTablesServiceDNS(rules string) ipvsSnapshot {
	type rule struct{ jump, address, protocol, port, endpoint string }
	chains := make(map[string][]rule)
	for _, line := range strings.Split(rules, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "-A" {
			continue
		}
		var r rule
		for i := 2; i+1 < len(fields); i++ {
			value := fields[i+1]
			switch fields[i] {
			case "--comment":
				i++
				if strings.HasPrefix(value, "\"") && !strings.HasSuffix(value, "\"") {
					for i+1 < len(fields) {
						i++
						if strings.HasSuffix(fields[i], "\"") {
							break
						}
					}
				}
			case "-j":
				r.jump = value
				i++
			case "-d":
				r.address = value
				i++
			case "-p":
				r.protocol = value
				i++
			case "--dport":
				r.port = value
				i++
			case "--to-destination":
				r.endpoint = value
				i++
			}
		}
		chains[fields[1]] = append(chains[fields[1]], r)
	}
	var snapshot ipvsSnapshot
	services := make(map[netip.Addr]bool)
	destinations := make(map[ipvsDNSDestination]struct{})
	for _, entry := range chains["KUBE-SERVICES"] {
		if entry.port != "53" || (entry.protocol != "tcp" && entry.protocol != "udp") || !strings.HasPrefix(entry.jump, "KUBE-SVC-") {
			continue
		}
		prefix, err := netip.ParsePrefix(entry.address)
		if err != nil || prefix.Bits() != prefix.Addr().BitLen() {
			continue
		}
		protocol := unix.IPPROTO_UDP
		if entry.protocol == "tcp" {
			protocol = unix.IPPROTO_TCP
		}
		pending := []string{entry.jump}
		seen := make(map[string]bool)
		for len(pending) > 0 {
			chain := pending[0]
			pending = pending[1:]
			if seen[chain] {
				continue
			}
			seen[chain] = true
			for _, r := range chains[chain] {
				if r.protocol != "" && r.protocol != entry.protocol {
					continue
				}
				if r.jump == "DNAT" {
					endpoint, err := netip.ParseAddrPort(r.endpoint)
					if err == nil && endpoint.Port() != 0 && endpoint.Addr().Is6() == prefix.Addr().Is6() {
						services[prefix.Addr()] = true
						destinations[ipvsDNSDestination{protocol: protocol, endpoint: endpoint}] = struct{}{}
					}
				} else if strings.HasPrefix(r.jump, "KUBE-SVC-") || strings.HasPrefix(r.jump, "KUBE-SVL-") || strings.HasPrefix(r.jump, "KUBE-SEP-") {
					pending = append(pending, r.jump)
				}
			}
		}
	}
	for address := range services {
		snapshot.services = append(snapshot.services, address)
	}
	sort.Slice(snapshot.services, func(i, j int) bool { return snapshot.services[i].Less(snapshot.services[j]) })
	snapshot.destinations = sortedIPVSDNSDestinations(destinations)
	return snapshot
}

func readIPTablesServiceDNS() (ipvsSnapshot, error) {
	var snapshot ipvsSnapshot
	for _, name := range []string{"iptables-save", "ip6tables-save"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		output, err := exec.Command(path, "-t", "nat").CombinedOutput()
		if err != nil {
			return ipvsSnapshot{}, E.Extend(err, name+": "+string(output))
		}
		next := parseIPTablesServiceDNS(string(output))
		snapshot.services = append(snapshot.services, next.services...)
		snapshot.destinations = append(snapshot.destinations, next.destinations...)
	}
	return snapshot, nil
}
