//go:build linux

package tun

import (
	"fmt"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"

	"github.com/metacubex/nftables"
	"github.com/metacubex/nftables/binaryutil"
	"github.com/metacubex/nftables/expr"
	"golang.org/x/sys/unix"
)

func (r *autoRedirect) serviceDNSPrefixes(ipv6 bool, destination bool) []netip.Prefix {
	var result []netip.Prefix
	provider := r.serviceDNSAddresses
	if destination && r.serviceDNSDestinations != nil {
		provider = r.serviceDNSDestinations
	}
	if provider != nil {
		seen := make(map[netip.Addr]bool)
		for _, address := range provider() {
			if address.Is6() == ipv6 && !seen[address] {
				seen[address] = true
				result = append(result, netip.PrefixFrom(address, address.BitLen()))
			}
		}
	}
	return result
}

func (r *autoRedirect) nftablesServiceDNSSet(nft *nftables.Conn, table *nftables.Table, update bool) error {
	if r.serviceDNSAddresses == nil && r.serviceDNSDestinations == nil {
		return nil
	}

	for i, family := range []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyIPv6} {
		if i == 0 && !r.enableIPv4 || i == 1 && !r.enableIPv6 {
			continue
		}
		for _, destination := range []bool{false, true} {
			index := i
			if destination {
				index += 2
			}
			if r.serviceDNSSetIDs[index] == 0 {
				r.serviceDNSSetIDs[index] = atomic.AddUint32(&allocSetID, 1)
			}
			_, err := nftablesCreateIPSet(nft, table, r.serviceDNSSetIDs[index], fmt.Sprintf("service_dns_%d", index), family, nil, r.serviceDNSPrefixes(i == 1, destination), false, update)
			if err != nil {
				return err
			}
		}

		if err := r.nftablesServiceDNSReplies(nft, table, i, update); err != nil {
			return err
		}

	}
	return nil
}

func (r *autoRedirect) nftablesServiceDNSBypass(nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain) error {
	if r.serviceDNSAddresses == nil && r.serviceDNSDestinations == nil {
		return nil
	}

	servers, err := r.tunOptions.DNSServerAddress()
	if err != nil {
		return err
	}
	ports := r.tunOptions.serviceDNSPorts()
	for i, family := range []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyIPv6} {
		if i == 0 && !r.enableIPv4 || i == 1 && !r.enableIPv6 {
			continue
		}
		length, source, destination := uint32(4), uint32(12), uint32(16)
		if i == 1 {
			length, source, destination = 16, 8, 24
		}
		for _, port := range ports {
			for _, protocol := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
				for _, offset := range []uint32{source, destination} {
					setIndex := i
					if offset == destination {
						setIndex += 2
					}
					conditions := []expr.Any{
						&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(family)}},
						&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{protocol}},
						&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(port)},
						&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
						&expr.Lookup{SourceRegister: 1, SetID: r.serviceDNSSetIDs[setIndex], SetName: fmt.Sprintf("service_dns_%d", setIndex)},
					}
					if offset == source {
						for _, server := range servers {
							if server.Is6() == (i == 1) {
								conditions = append(conditions,
									&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: destination, Len: length},
									&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: server.AsSlice()})
							}
						}
					}
					conditions = append(conditions, &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictReturn})
					nft.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: conditions})
				}
			}
		}
		for _, protocol := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
			protoRegister := uint32(unix.NFT_REG32_00) + length/4
			portRegister := protoRegister + 1
			nft.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(family)}},
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{protocol}},
				&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: unix.NFT_REG32_00, Base: expr.PayloadBaseNetworkHeader, Offset: source, Len: length},
				&expr.Immediate{Register: protoRegister, Data: []byte{protocol, 0, 0, 0}},
				&expr.Immediate{Register: portRegister, Data: []byte{0, 0, 0, 0}},
				&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: portRegister, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 2},
				&expr.Lookup{SourceRegister: unix.NFT_REG32_00, SetID: r.serviceDNSSetIDs[i+4], SetName: fmt.Sprintf("service_dns_replies_%d", i)},
				&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictReturn},
			}})
		}

	}
	return nil
}

func (r *autoRedirect) syncIPTablesServiceDNS(path string) error {
	ipv6 := path != r.iptablesPath
	var servers []netip.Addr
	var err error
	if r.serviceDNSAddresses != nil || r.serviceDNSDestinations != nil {
		servers, err = r.tunOptions.DNSServerAddress()
		if err != nil {
			return err
		}
	}
	var rules strings.Builder
	rules.WriteString("*nat\n")
	names, err := r.workloadIngress()
	if err != nil {
		return err
	}
	ports := r.tunOptions.serviceDNSPorts()
	for _, output := range []bool{false, true} {
		chain := r.tableName + "-service-dns"
		verdict := "ACCEPT"
		if output {
			chain = r.tableName + "-dns-output"
			verdict = "RETURN"
		}
		fmt.Fprintf(&rules, "-F %s\n", chain)
		if !output {
			for _, name := range names {
				fmt.Fprintf(&rules, "-A %s -i %s -p tcp -j ACCEPT\n", chain, name)
			}
		}
		for _, address := range servers {
			if address.Is6() == ipv6 {
				if output {
					fmt.Fprintf(&rules, "-A %s -d %s -g %s-output\n", chain, address, r.tableName)
				} else {
					fmt.Fprintf(&rules, "-A %s -d %s -j RETURN\n", chain, address)
				}
			}
		}
		for _, selector := range []string{"-s", "-d"} {
			for _, prefix := range r.serviceDNSPrefixes(ipv6, selector == "-d") {
				for _, protocol := range []string{"udp", "tcp"} {
					for _, port := range ports {
						fmt.Fprintf(&rules, "-A %s %s %s -p %s --dport %d -j %s\n", chain, selector, prefix.Addr(), protocol, port, verdict)
					}
				}
			}
		}
		if r.serviceDNSBackends != nil {
			for _, backend := range r.serviceDNSBackends() {
				if backend.Address.Addr().Is6() == ipv6 {
					fmt.Fprintf(&rules, "-A %s -s %s -p %s --sport %d -j %s\n", chain, backend.Address.Addr(), backend.Network, backend.Address.Port(), verdict)
				}
			}
		}
		if output {
			// Returning from this entry resumes nat OUTPUT, including kube-proxy
			// DNAT. Unmatched traffic continues only through our redirect chain.
			fmt.Fprintf(&rules, "-A %s -g %s-output\n", chain, r.tableName)
		}
	}

	rules.WriteString("COMMIT\n")
	command := exec.Command(path+"-restore", "--wait", "5", "--noflush")
	command.Stdin = strings.NewReader(rules.String())
	out, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("update service DNS protection: %w: %s", err, out)
	}
	return nil
}

func (r *autoRedirect) syncServiceDNS() error {
	if runtime.GOOS != "linux" || !r.tunOptions.AutoRoute && r.serviceDNSAddresses == nil && r.serviceDNSDestinations == nil {
		return nil
	}

	r.serviceDNSAccess.Lock()
	defer r.serviceDNSAccess.Unlock()
	if !r.serviceDNSActive {
		return nil
	}
	var err error
	if r.useNFTables {
		err = r.updateNFTablesServiceDNS()
	} else {
		for _, path := range []string{r.iptablesPath, r.ip6tablesPath} {
			if path != "" {
				if err = r.syncIPTablesServiceDNS(path); err != nil {
					break
				}
			}
		}
	}
	return err
}

func (r *autoRedirect) UpdateServiceDNS() {
	if err := r.syncServiceDNS(); err != nil && r.logger != nil {
		r.logger.Error("update service DNS protection: ", err)
	}
}

func (r *autoRedirect) updateNFTablesServiceDNS() error {
	nft, err := nftables.New()
	if err != nil {
		return err
	}
	defer nft.CloseLasting()
	table, err := nft.ListTableOfFamily(r.tableName, nftables.TableFamilyINet)
	if err != nil {
		return err
	}
	if err = r.nftablesWorkloadIngressSet(nft, table, true); err != nil {
		return err
	}
	if err = r.nftablesServiceDNSSet(nft, table, true); err != nil {
		return err
	}
	return nft.Flush()
}

func (r *autoRedirect) nftablesServiceDNSReplies(nft *nftables.Conn, table *nftables.Table, family int, update bool) error {
	index := family + 4
	if r.serviceDNSSetIDs[index] == 0 {
		r.serviceDNSSetIDs[index] = atomic.AddUint32(&allocSetID, 1)
	}
	addressType := nftables.TypeIPAddr
	if family == 1 {
		addressType = nftables.TypeIP6Addr
	}
	set := &nftables.Set{Table: table, ID: r.serviceDNSSetIDs[index], Name: fmt.Sprintf("service_dns_replies_%d", family), KeyType: nftables.MustConcatSetType(addressType, nftables.TypeInetProto, nftables.TypeInetService), Concatenation: true}
	if update {
		nft.FlushSet(set)
	} else if err := nft.AddSet(set, nil); err != nil {
		return err
	}
	var elements []nftables.SetElement
	seen := make(map[string]bool)
	if r.serviceDNSBackends != nil {
		for _, backend := range r.serviceDNSBackends() {
			if backend.Address.Addr().Is6() != (family == 1) {
				continue
			}
			protocol := byte(unix.IPPROTO_UDP)
			if backend.Network == "tcp" {
				protocol = unix.IPPROTO_TCP
			}
			key := append([]byte(nil), backend.Address.Addr().AsSlice()...)
			key = append(key, protocol, 0, 0, 0, byte(backend.Address.Port()>>8), byte(backend.Address.Port()), 0, 0)
			if !seen[string(key)] {
				elements = append(elements, nftables.SetElement{Key: key})
				seen[string(key)] = true
			}
		}
	}
	if len(elements) > 0 {
		return nft.SetAddElements(set, elements)
	}
	return nil
}
