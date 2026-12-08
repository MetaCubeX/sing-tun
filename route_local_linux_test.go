//go:build linux

package tun

import (
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/sing/common/logger"
	"github.com/sagernet/netlink"
	"github.com/stretchr/testify/require"
)

func TestLocalWorkloadIngress(t *testing.T) {
	bridge := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-test", Index: 10}}
	member := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth-test", Index: 11, MasterIndex: 10}}
	physical := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "eth0", Index: 12, MasterIndex: 10}}
	require.False(t, isLocalWorkloadIngress(bridge, []netlink.Link{bridge}))
	require.True(t, isLocalWorkloadIngress(bridge, []netlink.Link{bridge, member}))
	require.False(t, isLocalWorkloadIngress(bridge, []netlink.Link{bridge, member, physical}))
	for _, name := range []string{"cali123", "lxc123"} {
		require.True(t, isLocalWorkloadIngress(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}}, nil))
	}
	for _, name := range []string{"eth0", "tunl0", "vxlan.calico", "cilium_host"} {
		require.False(t, isLocalWorkloadIngress(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}}, nil))
	}
}

func TestAutoRouteLocalScope(t *testing.T) {
	for _, localOnly := range []bool{true, false} {
		for _, bridge := range []bool{false, true} {
			name := "gateway"
			if localOnly {
				name = "node"
			}
			if bridge {
				name += "-bridge"
			}
			t.Run(name, func(t *testing.T) {
				runCalicoIntegration(t, func() {
					setupForwardingPeers(t, "cali-pod")
					ingress := "cali-pod"
					if bridge {
						runTestIP(t, "link", "add", "br-test", "type", "bridge")
						runTestIP(t, "addr", "flush", "dev", "cali-pod")
						runTestIP(t, "-6", "addr", "flush", "dev", "cali-pod")
						runTestIP(t, "addr", "add", "10.85.1.1/24", "dev", "br-test")
						runTestIP(t, "-6", "addr", "add", "fd52:1::1/64", "dev", "br-test", "nodad")
						runTestIP(t, "link", "set", "br-test", "up")
						runTestIP(t, "link", "set", "cali-pod", "master", "br-test")
						ingress = "br-test"
					}
					runTestIP(t, "route", "add", "default", "via", "192.0.2.2", "dev", "edge0")
					runTestIP(t, "-6", "route", "add", "default", "via", "fd51:1::2", "dev", "edge0")
					dev, err := New(Options{Name: "test-tun", MTU: 1500, AutoRoute: true, AutoRouteLocalOnly: localOnly, DNSMode: DNSModeDisabled,
						Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}, Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
						IPRoute2RuleIndex: 19000, IPRoute2TableIndex: 19001, Logger: logger.NOP()})
					require.NoError(t, err)
					n := dev.(*NativeTun)
					t.Cleanup(func() { require.NoError(t, n.Close()) })
					for _, tc := range []struct{ flag, transit, pod, destination string }{
						{"-4", "192.0.2.2", "10.85.1.27", "203.0.113.7"}, {"-6", "fd51:1::2", "fd52:1::27", "2001:db8::7"},
					} {
						for _, proto := range []string{"udp", "tcp"} {
							for _, ingress := range []struct{ source, device string }{{tc.transit, "edge0"}, {tc.pod, ingress}} {
								got := runTestIP(t, tc.flag, "route", "get", tc.destination, "from", ingress.source, "iif", ingress.device, "ipproto", proto, "dport", "53")
								want := "test-tun"
								if localOnly && ingress.device == "edge0" {
									want = "edge0"
								}
								require.Contains(t, got, "dev "+want+" ")
							}
						}
					}
					out, err := exec.Command("ip", "netns", "exec", "backend", "python3", "-c", `import socket; s=socket.socket(type=socket.SOCK_DGRAM); s.sendto(b"local-scope-pod",("203.0.113.7",53))`).CombinedOutput()
					require.NoError(t, err, string(out))
					readCalicoTestTUN(t, n, "local-scope-pod")
					if localOnly && !bridge {
						runTestIP(t, "link", "set", "cali-pod", "down")
						runTestIP(t, "link", "set", "cali-pod", "name", "veth-pod")
						runTestIP(t, "link", "set", "veth-pod", "up")
						require.Eventually(t, func() bool {
							got := runTestIP(t, "route", "get", "203.0.113.7", "from", "10.85.1.27", "iif", "veth-pod", "ipproto", "udp", "dport", "53")
							return strings.Contains(got, "dev edge0 ")
						}, 8*time.Second, 50*time.Millisecond, "removed workload ingress must not retain a TUN rule")
					}
				})
			})
		}
	}
}
