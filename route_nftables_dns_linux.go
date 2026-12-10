//go:build linux

package tun

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/mdlayher/netlink"
	"github.com/metacubex/nftables"
	"github.com/metacubex/nftables/expr"
	"golang.org/x/sys/unix"
)

// Follow kube-proxy's DNS service-ips entries, including anonymous verdict
// maps used for endpoint selection. Unreachable and non-DNS chains are ignored.
func readNFTablesServiceDNS(family nftables.TableFamily) (ipvsSnapshot, error) {
	nft, err := nftables.New()
	if err != nil {
		return ipvsSnapshot{}, err
	}
	defer nft.CloseLasting()
	tables, err := nft.ListTablesOfFamily(family)
	if err != nil {
		return ipvsSnapshot{}, err
	}
	var table *nftables.Table
	for _, candidate := range tables {
		if candidate.Name == "kube-proxy" {
			table = candidate
			break
		}
	}
	if table == nil {
		return ipvsSnapshot{}, nil
	}
	sets, err := nft.GetSets(table)
	if err != nil {
		return ipvsSnapshot{}, err
	}
	maps := make(map[string]*nftables.Set)
	for _, set := range sets {
		// The pinned decoder assigns verdict value types to KeyType.
		if set.IsMap && (set.DataType.Name == "verdict" || set.KeyType.Name == "verdict") {
			maps[set.Name] = set
		}
	}
	if maps["service-ips"] == nil {
		return ipvsSnapshot{}, nil
	}
	elements := make(map[string][]nftables.SetElement)
	loadMap := func(name string) ([]nftables.SetElement, error) {
		if loaded, ok := elements[name]; ok {
			return loaded, nil
		}
		loaded, err := nft.GetSetElements(maps[name])
		if err == nil {
			elements[name] = loaded
		}
		return loaded, err
	}
	frontends, err := loadMap("service-ips")
	if err != nil {
		return ipvsSnapshot{}, err
	}
	addressSize := 4
	if family == nftables.TableFamilyIPv6 {
		addressSize = 16
	}
	services := make(map[netip.Addr]bool)
	backends := make(map[ipvsDNSDestination]struct{})
	rules := make(map[string][]*nftables.Rule)
	for _, frontend := range frontends {
		// Concatenated nftables fields each occupy a multiple of four bytes.
		if len(frontend.Key) != addressSize+8 || binary.BigEndian.Uint16(frontend.Key[addressSize+4:]) != 53 {
			continue
		}
		protocol := int(frontend.Key[addressSize])
		if protocol != unix.IPPROTO_UDP && protocol != unix.IPPROTO_TCP {
			continue
		}
		address, ok := netip.AddrFromSlice(frontend.Key[:addressSize])
		if !ok {
			continue
		}
		chain, err := nftablesElementChain(frontend)
		if err != nil {
			return ipvsSnapshot{}, err
		}
		pending := []string{chain}
		seen := make(map[string]bool)
		for len(pending) > 0 {
			chain = pending[0]
			pending = pending[1:]
			if chain == "" || seen[chain] {
				continue
			}
			seen[chain] = true
			current, loaded := rules[chain]
			if !loaded {
				current, err = nft.GetRules(table, &nftables.Chain{Name: chain, Table: table})
				if err != nil {
					return ipvsSnapshot{}, err
				}
				rules[chain] = current
			}
			for _, rule := range current {
				registers := make(map[uint32][]byte)
				for _, expression := range rule.Exprs {
					switch value := expression.(type) {
					case *expr.Immediate:
						registers[value.Register] = value.Data
					case *expr.Verdict:
						if value.Kind == expr.VerdictGoto || value.Kind == expr.VerdictJump {
							pending = append(pending, value.Chain)
						}
					case *expr.Lookup:
						if maps[value.SetName] == nil {
							continue
						}
						entries, err := loadMap(value.SetName)
						if err != nil {
							return ipvsSnapshot{}, err
						}
						for _, entry := range entries {
							target, err := nftablesElementChain(entry)
							if err != nil {
								return ipvsSnapshot{}, err
							}
							pending = append(pending, target)
						}
					case *expr.NAT:
						if value.Type != expr.NATTypeDestNAT || value.Family != uint32(family) {
							continue
						}
						ip, valid := netip.AddrFromSlice(registers[value.RegAddrMin])
						port := registers[value.RegProtoMin]
						if !valid || ip.Is6() != address.Is6() || len(port) < 2 {
							return ipvsSnapshot{}, fmt.Errorf("read kube-proxy DNS endpoint in chain %s: missing DNAT address or port", chain)
						}
						endpoint := netip.AddrPortFrom(ip, binary.BigEndian.Uint16(port))
						if endpoint.Port() != 0 {
							services[address] = true
							backends[ipvsDNSDestination{protocol: protocol, endpoint: endpoint}] = struct{}{}
						}
					}
				}
			}
		}
	}
	var snapshot ipvsSnapshot
	for address := range services {
		snapshot.services = append(snapshot.services, address)
	}
	sort.Slice(snapshot.services, func(i, j int) bool { return snapshot.services[i].Less(snapshot.services[j]) })
	snapshot.destinations = sortedIPVSDNSDestinations(backends)
	return snapshot, nil
}

func nftablesElementChain(element nftables.SetElement) (string, error) {
	// The pinned nftables decoder returns verdict attributes in Val.
	decoder, err := netlink.NewAttributeDecoder(element.Val)
	if err != nil {
		return "", err
	}
	decoder.ByteOrder = binary.BigEndian
	var kind expr.VerdictKind
	var chain string
	for decoder.Next() {
		switch decoder.Type() {
		case unix.NFTA_VERDICT_CODE:
			kind = expr.VerdictKind(int32(decoder.Uint32()))
		case unix.NFTA_VERDICT_CHAIN:
			chain = strings.TrimRight(string(decoder.Bytes()), "\x00")
		}
	}
	if err := decoder.Err(); err != nil {
		return "", err
	}
	if kind != expr.VerdictGoto && kind != expr.VerdictJump {
		return "", nil
	}
	return chain, nil
}
