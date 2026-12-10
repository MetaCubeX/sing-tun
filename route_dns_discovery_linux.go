//go:build linux

package tun

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"sort"

	"github.com/metacubex/nftables"
)

func (b *autoRouteIPVSDNSBypass) LoadSnapshot() (ipvsSnapshot, error) {
	b.snapshotAccess.Lock()
	defer b.snapshotAccess.Unlock()
	type source struct {
		name string
		load func() (ipvsSnapshot, error)
	}
	sources := []source{{"ipvs", func() (ipvsSnapshot, error) {
		snapshot, err := readIPVSSnapshot(b.path)
		if os.IsNotExist(err) {
			err = nil
		}
		return snapshot, err
	}}}
	if b.path == ipvsTablePath {
		sources = append(sources,
			source{"iptables", func() (ipvsSnapshot, error) { return readIPTablesServiceDNSFamily("iptables-save") }},
			source{"ip6tables", func() (ipvsSnapshot, error) { return readIPTablesServiceDNSFamily("ip6tables-save") }},
			source{"nftables-ip", func() (ipvsSnapshot, error) { return readNFTablesServiceDNS(nftables.TableFamilyIPv4) }},
			source{"nftables-ip6", func() (ipvsSnapshot, error) { return readNFTablesServiceDNS(nftables.TableFamilyIPv6) }})
	}
	if b.snapshots == nil {
		b.snapshots = make(map[string]ipvsSnapshot)
	}
	var snapshot ipvsSnapshot
	var readErr error
	services := make(map[netip.Addr]bool)
	backends := make(map[ipvsDNSDestination]struct{})
	for _, source := range sources {
		next, err := source.load()
		if errors.Is(err, exec.ErrNotFound) {
			if _, observed := b.snapshots[source.name]; !observed {
				continue
			}
		}
		if err == nil {
			// A successful empty read removes stale entries; an error retains
			// only this source's last complete snapshot.
			b.snapshots[source.name] = next
		} else {
			readErr = errors.Join(readErr, err)
		}
		current := b.snapshots[source.name]
		for _, address := range current.services {
			services[address] = true
		}
		for _, backend := range current.destinations {
			backends[backend] = struct{}{}
		}
		for i, active := range current.hasServices {
			snapshot.hasServices[i] = snapshot.hasServices[i] || active
		}
	}
	for address := range services {
		snapshot.services = append(snapshot.services, address)
	}
	sort.Slice(snapshot.services, func(i, j int) bool { return snapshot.services[i].Less(snapshot.services[j]) })
	snapshot.destinations = sortedIPVSDNSDestinations(backends)
	return snapshot, readErr
}
