//go:build linux

package tun

import (
	"net/netip"
	"runtime"
	"sync/atomic"

	"github.com/metacubex/nftables"
	"github.com/metacubex/nftables/binaryutil"
	"github.com/metacubex/nftables/expr"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

func (r *autoRedirect) nftablesMarkedWorkloadRedirect(nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain, conditions []expr.Any) {
	if r.workloadIngressSetID == 0 || !r.tunOptions.AutoRedirectMarkMode || chain.Hooknum != nftables.ChainHookPrerouting {
		return
	}
	for i, addresses := range [][]netip.Prefix{r.tunOptions.Inet4Address, r.tunOptions.Inet6Address} {
		if len(addresses) == 0 {
			continue
		}
		family := nftables.TableFamilyIPv4
		if i == 1 {
			family = nftables.TableFamilyIPv6
		}
		expressions := append([]expr.Any(nil), conditions...)
		expressions = append(expressions,
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(family)}},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Lookup{SourceRegister: 1, SetID: r.workloadIngressSetID, SetName: "local_workload_ingress"})
		loopbacks := r.tunOptions.Inet4LoopbackAddress
		loopbackSetName := "inet4_local_redirect_address_set"
		if i == 1 {
			loopbacks = r.tunOptions.Inet6LoopbackAddress
			loopbackSetName = "inet6_local_redirect_address_set"
		}
		if len(loopbacks) > 0 {
			expressions = append(expressions, nftablesCreateDestinationIPSetExprs(uint32(7+i), loopbackSetName, family, true)...)
		}
		// A fixed local address permits TCP NAT on unnumbered CNI devices.
		expressions = append(expressions,
			&expr.Immediate{Register: 1, Data: addresses[0].Addr().AsSlice()},
			&expr.Immediate{Register: 2, Data: binaryutil.BigEndian.PutUint16(r.redirectPort())},
			&expr.Counter{},
			&expr.NAT{Type: expr.NATTypeDestNAT, Family: uint32(family), RegAddrMin: 1, RegProtoMin: 2, Specified: true},
			&expr.Verdict{Kind: expr.VerdictReturn})
		nft.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: expressions})
	}
}

func (r *autoRedirect) workloadIngress() ([]string, error) {
	if runtime.GOOS != "linux" || !r.tunOptions.AutoRoute {
		return nil, nil
	}
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, link := range links {
		name := link.Attrs().Name
		if isLocalWorkloadIngress(link, links) || isCNIDNSInterface(name) || name == "cilium_host" || name == "bpfin.cali" {
			names = append(names, link.Attrs().Name)
		}
	}
	return names, nil
}

func (r *autoRedirect) nftablesWorkloadIngressSet(nft *nftables.Conn, table *nftables.Table, update bool) error {
	if runtime.GOOS != "linux" || !r.tunOptions.AutoRoute {
		return nil
	}
	names, err := r.workloadIngress()
	if err != nil {
		return err
	}
	if r.workloadIngressSetID == 0 {
		r.workloadIngressSetID = atomic.AddUint32(&allocSetID, 1)
	}
	set := &nftables.Set{Table: table, ID: r.workloadIngressSetID, Name: "local_workload_ingress", KeyType: nftables.TypeIFName, KeyByteOrder: binaryutil.NativeEndian}
	var elements []nftables.SetElement
	for _, name := range names {
		elements = append(elements, nftables.SetElement{Key: nftablesIfname(name)})
	}
	if update {
		nft.FlushSet(set)
		if len(elements) > 0 {
			return nft.SetAddElements(set, elements)
		}
		return nil
	}
	return nft.AddSet(set, elements)
}

func (r *autoRedirect) nftablesPreserveNativeWorkload(nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain) {
	if r.workloadIngressSetID == 0 {
		return
	}
	var destination []expr.Any
	switch chain.Hooknum {
	case nftables.ChainHookPrerouting:
		destination = []expr.Any{&expr.Fib{Register: 1, ResultOIFNAME: true, FlagDADDR: true}}
	case nftables.ChainHookOutput:
		destination = []expr.Any{&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1}}
	default:
		return
	}
	destination = append(destination,
		&expr.Lookup{SourceRegister: 1, SetID: r.workloadIngressSetID, SetName: "local_workload_ingress"},
		&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictReturn})
	nft.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: destination})
}

func (r *autoRedirect) nftablesWorkloadRedirectConditions(chain *nftables.Chain) []expr.Any {
	if runtime.GOOS != "linux" || !r.tunOptions.AutoRoute || chain.Hooknum != nftables.ChainHookPrerouting {
		return nil
	}
	// Workload traffic retains native routes or enters TUN. REDIRECT cannot
	// select an IPv4 address on unnumbered CNI interfaces.
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Lookup{SourceRegister: 1, SetID: r.workloadIngressSetID, SetName: "local_workload_ingress", Invert: true},
	}
}
