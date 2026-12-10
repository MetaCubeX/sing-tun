//go:build linux

package tun

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestDNSDiscoveryKeepsSuccessfulSources(t *testing.T) {
	runCalicoIntegration(t, func() {
		for _, chain := range []string{"KUBE-SERVICES", "KUBE-SVC-DNS", "KUBE-SEP-DNS"} {
			require.NoError(t, runIPTables("iptables", "-t", "nat", "-N", chain))
		}
		require.NoError(t, runIPTables("iptables", "-t", "nat", "-A", "KUBE-SERVICES", "-d", "10.96.0.10/32", "-p", "udp", "--dport", "53", "-j", "KUBE-SVC-DNS"))
		require.NoError(t, runIPTables("iptables", "-t", "nat", "-A", "KUBE-SVC-DNS", "-j", "KUBE-SEP-DNS"))
		setBackend := func(address string) {
			require.NoError(t, runIPTables("iptables", "-t", "nat", "-F", "KUBE-SEP-DNS"))
			require.NoError(t, runIPTables("iptables", "-t", "nat", "-A", "KUBE-SEP-DNS", "-p", "udp", "-j", "DNAT", "--to-destination", address))
		}
		setBackend("10.85.1.27:53")
		b := &autoRouteIPVSDNSBypass{path: ipvsTablePath}
		snapshot, err := b.LoadSnapshot()
		require.NoError(t, err)
		require.Contains(t, snapshot.destinations, ipvsDNSDestination{protocol: unix.IPPROTO_UDP, endpoint: netip.MustParseAddrPort("10.85.1.27:53")})

		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "ip6tables-save"), []byte("#!/bin/sh\necho 'IPv6 NAT unavailable' >&2\nexit 3\n"), 0700))
		t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
		setBackend("10.85.1.28:5353")
		snapshot, err = b.LoadSnapshot()
		require.ErrorContains(t, err, "IPv6 NAT unavailable")
		require.Equal(t, []ipvsDNSDestination{{protocol: unix.IPPROTO_UDP, endpoint: netip.MustParseAddrPort("10.85.1.28:5353")}}, snapshot.destinations, "a failed IPv6 reader must not discard a successful IPv4 update")

		require.NoError(t, runIPTables("iptables", "-t", "nat", "-F", "KUBE-SERVICES"))
		snapshot, err = b.LoadSnapshot()
		require.Error(t, err)
		require.Empty(t, snapshot.destinations, "a successful empty IPv4 snapshot must remove its old backend")
	})
}

func TestDNSDiscoveryRetainsFailedSourceUntilRecovery(t *testing.T) {
	runCalicoIntegration(t, func() {
		for _, chain := range []string{"KUBE-SERVICES", "KUBE-SVC-DNS", "KUBE-SEP-DNS"} {
			require.NoError(t, runIPTables("iptables", "-t", "nat", "-N", chain))
		}
		require.NoError(t, runIPTables("iptables", "-t", "nat", "-A", "KUBE-SERVICES", "-d", "10.96.0.10/32", "-p", "tcp", "--dport", "53", "-j", "KUBE-SVC-DNS"))
		require.NoError(t, runIPTables("iptables", "-t", "nat", "-A", "KUBE-SVC-DNS", "-j", "KUBE-SEP-DNS"))
		require.NoError(t, runIPTables("iptables", "-t", "nat", "-A", "KUBE-SEP-DNS", "-p", "tcp", "-j", "DNAT", "--to-destination", "10.85.1.27:53"))
		b := &autoRouteIPVSDNSBypass{path: ipvsTablePath}
		before, err := b.LoadSnapshot()
		require.NoError(t, err)
		require.NotEmpty(t, before.destinations)
		originalPath := os.Getenv("PATH")
		dir := t.TempDir()
		wrapper := filepath.Join(dir, "iptables-save")
		require.NoError(t, os.WriteFile(wrapper, []byte("#!/bin/sh\nexit 3\n"), 0700))
		t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
		during, err := b.LoadSnapshot()
		require.Error(t, err)
		require.Equal(t, before.destinations, during.destinations)
		t.Setenv("PATH", dir)
		require.NoError(t, os.Remove(wrapper))
		missing, err := b.LoadSnapshot()
		require.Error(t, err, "a previously available reader disappearing is not a successful empty snapshot")
		require.Equal(t, before.destinations, missing.destinations)
		t.Setenv("PATH", originalPath)
		require.NoError(t, runIPTables("iptables", "-t", "nat", "-F", "KUBE-SERVICES"))
		after, err := b.LoadSnapshot()
		require.NoError(t, err)
		require.Empty(t, after.destinations)
	})
}

func TestNativeNFTablesDNSServiceDiscovery(t *testing.T) {
	for _, family := range []string{"ip", "ip6"} {
		t.Run(family, func(t *testing.T) {
			runCalicoIntegration(t, func() {
				vip, first, second, stale := "10.96.0.10", "10.85.1.27", "10.85.1.28", "10.85.1.99"
				addressType := "ipv4_addr"
				if family == "ip6" {
					vip, first, second, stale = "fd96::10", "fd85::27", "fd85::28", "fd85::99"
					addressType = "ipv6_addr"
				}
				endpoint := func(address string, port uint16) string {
					return netip.AddrPortFrom(netip.MustParseAddr(address), port).String()
				}
				// This is kube-proxy's service-ips dispatch and anonymous endpoint verdict map.
				program := fmt.Sprintf(`table %s kube-proxy {
map service-ips { type %s . inet_proto . inet_service : verdict;
elements = { %s . udp . 53 : goto service-dns, %s . tcp . 53 : goto service-dns, %s . tcp . 80 : goto service-web }; }
chain service-dns { numgen random mod 2 vmap { 0 : goto endpoint-a, 1 : goto endpoint-b }; }
chain endpoint-a { meta l4proto { tcp, udp } dnat to %s; }
chain endpoint-b { meta l4proto { tcp, udp } dnat to %s; }
chain service-web { meta l4proto tcp dnat to %s; }
chain stale-endpoint { meta l4proto udp dnat to %s; }
}`, family, addressType, vip, vip, vip, endpoint(first, 53), endpoint(second, 5353), endpoint(stale, 53), endpoint(stale, 53))
				cmd := exec.Command("nft", "-f", "-")
				cmd.Stdin = strings.NewReader(program)
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, string(out))
				b := &autoRouteIPVSDNSBypass{path: ipvsTablePath}
				snapshot, err := b.LoadSnapshot()
				require.NoError(t, err)
				require.Equal(t, []netip.Addr{netip.MustParseAddr(vip)}, snapshot.services)
				var expected []ipvsDNSDestination
				for _, protocol := range []int{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
					expected = append(expected,
						ipvsDNSDestination{protocol: protocol, endpoint: netip.MustParseAddrPort(endpoint(first, 53))},
						ipvsDNSDestination{protocol: protocol, endpoint: netip.MustParseAddrPort(endpoint(second, 5353))})
				}
				require.ElementsMatch(t, expected, snapshot.destinations)
				require.Empty(t, snapshot.hasServices, "native nftables must not enable IPVS-specific routing")
				out, err = exec.Command("nft", "delete", "table", family, "kube-proxy").CombinedOutput()
				require.NoError(t, err, string(out))
				snapshot, err = b.LoadSnapshot()
				require.NoError(t, err)
				require.Empty(t, snapshot.destinations, "successful table removal must discard its cached endpoints")
			})
		})
	}
}
