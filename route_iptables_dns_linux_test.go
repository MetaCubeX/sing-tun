//go:build linux

package tun

import (
	"errors"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"net/netip"
	"os/exec"
	"testing"
)

func readIPTablesServiceDNS() (ipvsSnapshot, error) {
	var snapshot ipvsSnapshot
	var readErr error
	for _, name := range []string{"iptables-save", "ip6tables-save"} {
		next, err := readIPTablesServiceDNSFamily(name)
		readErr = errors.Join(readErr, err)
		snapshot.services = append(snapshot.services, next.services...)
		snapshot.destinations = append(snapshot.destinations, next.destinations...)
	}
	return snapshot, readErr
}

func TestIPTablesServiceDNSSnapshot(t *testing.T) {
	rules := `*nat
-A KUBE-SERVICES -d 10.10.0.10/32 -p udp -m comment --comment "kube-system/kube-dns:dns cluster IP" --dport 53 -j KUBE-SVC-DNS
-A KUBE-SERVICES -d 10.10.0.10/32 -p tcp --dport 53 -j KUBE-SVC-TCP
-A KUBE-SERVICES -d 10.10.0.20/32 -p tcp --dport 80 -j KUBE-SVC-WEB
-A KUBE-SVC-DNS -j KUBE-MARK-MASQ
-A KUBE-SVC-DNS -m statistic --mode random --probability 0.5 -j KUBE-SEP-A
-A KUBE-SVC-DNS -j KUBE-SEP-B
-A KUBE-SVC-TCP -j KUBE-SVL-TCP
-A KUBE-SVL-TCP -j KUBE-SEP-C
-A KUBE-SEP-A -p udp -j DNAT --to-destination 10.122.1.2:53
-A KUBE-SEP-B -p udp -j DNAT --to-destination 10.122.2.3:5353
-A KUBE-SEP-C -p tcp -j DNAT --to-destination 10.122.1.2:53
-A KUBE-SVC-WEB -j KUBE-SEP-WEB
-A KUBE-SEP-WEB -p tcp -j DNAT --to-destination 10.122.3.4:53
-A DOCKER -p udp --dport 53 -j DNAT --to-destination 172.17.0.2:53
-A KUBE-SEP-STALE -p udp -j DNAT --to-destination 10.122.9.9:53
COMMIT
`
	snapshot := parseIPTablesServiceDNS(rules)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("10.10.0.10")}, snapshot.services)
	require.ElementsMatch(t, []ipvsDNSDestination{
		{protocol: unix.IPPROTO_UDP, endpoint: netip.MustParseAddrPort("10.122.1.2:53")},
		{protocol: unix.IPPROTO_UDP, endpoint: netip.MustParseAddrPort("10.122.2.3:5353")},
		{protocol: unix.IPPROTO_TCP, endpoint: netip.MustParseAddrPort("10.122.1.2:53")},
	}, snapshot.destinations)
	require.Empty(t, snapshot.hasServices, "iptables must not enable IPVS-specific routing")
	n := &NativeTun{ipvsDNSBypass: &autoRouteIPVSDNSBypass{observed: snapshot.destinations, observedServices: snapshot.services}}
	require.ElementsMatch(t, []netip.Addr{netip.MustParseAddr("10.122.1.2"), netip.MustParseAddr("10.122.2.3")}, n.ServiceDNSAddresses())
	require.Empty(t, parseIPTablesServiceDNS("*nat\nCOMMIT\n").destinations)
}

func TestIPTablesServiceDNSIPv6(t *testing.T) {
	snapshot := parseIPTablesServiceDNS(`-A KUBE-SERVICES -d fd10::a/128 -p tcp --dport 53 -j KUBE-SVC-DNS
-A KUBE-SVC-DNS -j KUBE-SEP-DNS
-A KUBE-SEP-DNS -p tcp -j DNAT --to-destination [fd12::2]:5353
`)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("fd10::a")}, snapshot.services)
	require.Equal(t, []ipvsDNSDestination{{protocol: unix.IPPROTO_TCP, endpoint: netip.MustParseAddrPort("[fd12::2]:5353")}}, snapshot.destinations)
}

func TestIPTablesServiceDNSLiveSnapshot(t *testing.T) {
	runCalicoIntegration(t, func() {
		for _, binary := range []string{"iptables", "iptables-legacy"} {
			require.NoError(t, runIPTables(binary, "-t", "nat", "-N", "KUBE-SERVICES"))
			require.NoError(t, runIPTables(binary, "-t", "nat", "-N", "KUBE-SVC-DNS"))
			require.NoError(t, runIPTables(binary, "-t", "nat", "-N", "KUBE-SEP-DNS"))
			require.NoError(t, runIPTables(binary, "-t", "nat", "-A", "KUBE-SERVICES", "-d", "10.96.0.10/32", "-p", "udp", "--dport", "53", "-j", "KUBE-SVC-DNS"))
			require.NoError(t, runIPTables(binary, "-t", "nat", "-A", "KUBE-SVC-DNS", "-j", "KUBE-SEP-DNS"))
			require.NoError(t, runIPTables(binary, "-t", "nat", "-A", "KUBE-SEP-DNS", "-p", "udp", "-j", "DNAT", "--to-destination", "10.85.1.27:5353"))
			// Inspect the selected backend, exactly as the topology loader does.
			output, err := exec.Command(binary+"-save", "-t", "nat").CombinedOutput()
			require.NoError(t, err, string(output))
			snapshot := parseIPTablesServiceDNS(string(output))
			require.Equal(t, []ipvsDNSDestination{{protocol: unix.IPPROTO_UDP, endpoint: netip.MustParseAddrPort("10.85.1.27:5353")}}, snapshot.destinations)
			for _, chain := range []string{"KUBE-SERVICES", "KUBE-SVC-DNS", "KUBE-SEP-DNS"} {
				require.NoError(t, runIPTables(binary, "-t", "nat", "-F", chain))
			}
			for _, chain := range []string{"KUBE-SERVICES", "KUBE-SVC-DNS", "KUBE-SEP-DNS"} {
				require.NoError(t, runIPTables(binary, "-t", "nat", "-X", chain))
			}
		}
	})
}
