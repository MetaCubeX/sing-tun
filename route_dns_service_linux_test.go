//go:build linux

package tun

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagernet/netlink"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestServiceDNSPrefixesDeduplicateVirtualServices(t *testing.T) {
	snapshot, err := parseIPVSSnapshot(strings.NewReader(`TCP 0A60000A:0035 rr
 -> 0A55011B:0035 Masq 1 0 0
UDP 0A60000A:0035 rr
 -> 0A55011B:0035 Masq 1 0 0
TCP [fd96::10]:0035 rr
 -> [fd85:1::27]:0035 Masq 1 0 0
UDP [fd96::10]:0035 rr
 -> [fd85:1::27]:0035 Masq 1 0 0
`))
	require.NoError(t, err)
	n := &NativeTun{ipvsDNSBypass: &autoRouteIPVSDNSBypass{observed: snapshot.destinations, observedServices: snapshot.services}}
	r := &autoRedirect{serviceDNSAddresses: n.ServiceDNSAddresses, serviceDNSDestinations: n.ServiceDNSDestinations}
	for _, tc := range []struct {
		ipv6         bool
		backend, vip string
	}{{false, "10.85.1.27/32", "10.96.0.10/32"}, {true, "fd85:1::27/128", "fd96::10/128"}} {
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix(tc.backend)}, r.serviceDNSPrefixes(tc.ipv6, false))
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix(tc.backend), netip.MustParsePrefix(tc.vip)}, r.serviceDNSPrefixes(tc.ipv6, true))
	}
}

func TestServiceDNSObservedTopologySurvivesInstalledState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ip_vs")
	require.NoError(t, os.WriteFile(path, []byte("TCP  0A60000A:0035 rr\n  -> 0A55011B:14E9 Masq 1 0 0\nUDP  0A60000A:0035 rr\n  -> 0A55011B:0035 Masq 1 0 0\n"), 0o600))
	bypass, err := newAutoRouteIPVSDNSBypass(path)
	require.NoError(t, err)
	n := &NativeTun{ipvsDNSBypass: bypass}
	bypass.Replace(nil)
	require.Empty(t, bypass.Destinations())
	require.Equal(t, []netip.Addr{netip.MustParseAddr("10.85.1.27")}, n.ServiceDNSAddresses())
	require.Contains(t, n.ServiceDNSDestinations(), netip.MustParseAddr("10.96.0.10"))
	require.ElementsMatch(t, []DNSHijackRule{
		{Network: "tcp", Address: netip.MustParseAddrPort("10.85.1.27:5353")},
		{Network: "udp", Address: netip.MustParseAddrPort("10.85.1.27:53")},
	}, n.ServiceDNSBackends())
}

func TestServiceDNSPoliciesRefreshInMarkMode(t *testing.T) {
	runCalicoIntegration(t, func() {
		path := filepath.Join(t.TempDir(), "ip_vs")
		n := newIPVSDNSRuleTestTun()
		n.options.AutoRedirectMarkMode = true
		n.options.DNSHijack = []DNSHijackRule{{Network: "udp", Address: netip.MustParseAddrPort("0.0.0.0:5353")}}
		updates := 0
		n.options.ServiceDNSChanged = func() { updates++ }
		t.Cleanup(func() { require.NoError(t, n.removeServiceDNSPolicies()) })
		write := func(endpoint string) {
			require.NoError(t, os.WriteFile(path, []byte("UDP  0A60000A:0035 rr\n  -> "+endpoint+":0035 Masq 1 0 0\n"), 0o600))
		}
		write("0A55011B")
		n.enableAutoRouteIPVSDNSBypass(path)
		n.refreshIPVSDNSBypass()
		require.Equal(t, 1, updates)
		rules, err := netlink.RuleList(unix.AF_INET)
		require.NoError(t, err)
		for _, rule := range rules {
			if rule.Src == netip.MustParsePrefix("10.85.1.27/32") {
				require.Equal(t, unix.RT_TABLE_MAIN, rule.Table)
				require.Equal(t, -1, rule.SuppressPrefixlen, "upstream must allow the main default route")
			}
		}
		show := runTestIP(t, "-4", "rule", "show")
		require.Contains(t, show, "from 10.85.1.27")
		require.Contains(t, show, "dport 5353")
		write("0A55011C")
		n.refreshIPVSDNSBypass()
		require.Equal(t, 2, updates)
		require.Equal(t, []netip.Addr{netip.MustParseAddr("10.85.1.28")}, n.ServiceDNSAddresses())
		show = runTestIP(t, "-4", "rule", "show")
		require.NotContains(t, show, "from 10.85.1.27")
		require.Contains(t, show, "from 10.85.1.28")
		require.NoError(t, n.removeServiceDNSPolicies())
		require.NotContains(t, runTestIP(t, "-4", "rule", "show"), "from 10.85.1.28")
	})
}
