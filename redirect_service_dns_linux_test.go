//go:build linux

package tun

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/sing/common/control"
	"github.com/metacubex/sing/common/logger"
	"github.com/stretchr/testify/require"
	"go4.org/netipx"
)

func TestHostDNSServiceDNAT(t *testing.T) {
	for _, backend := range []string{"legacy", "nftables", "nftables-marked"} {
		t.Run(backend, func(t *testing.T) {
			runCalicoIntegration(t, func() {
				marked := backend == "nftables-marked"
				port := "53"
				if marked {
					port = "3010"
				}
				setupForwardingPeers(t, "cali-pod")
				runTestIP(t, "route", "add", "default", "via", "192.0.2.2", "dev", "edge0")
				path, err := exec.LookPath("iptables-legacy")
				require.NoError(t, err)
				for _, chain := range []string{"KUBE-SERVICES", "KUBE-SVC-DNS", "KUBE-SEP-DNS"} {
					require.NoError(t, runIPTables(path, "-t", "nat", "-N", chain))
				}
				require.NoError(t, runIPTables(path, "-t", "nat", "-A", "OUTPUT", "-j", "KUBE-SERVICES"))
				require.NoError(t, runIPTables(path, "-t", "nat", "-A", "PREROUTING", "-j", "KUBE-SERVICES"))
				for _, proto := range []string{"udp", "tcp"} {
					require.NoError(t, runIPTables(path, "-t", "nat", "-A", "KUBE-SERVICES", "-d", "10.96.0.10/32", "-p", proto, "--dport", port, "-j", "KUBE-SVC-DNS"))
					require.NoError(t, runIPTables(path, "-t", "nat", "-A", "KUBE-SEP-DNS", "-p", proto, "-j", "DNAT", "--to-destination", "10.85.1.27:"+port))
				}
				require.NoError(t, runIPTables(path, "-t", "nat", "-A", "KUBE-SVC-DNS", "-j", "KUBE-SEP-DNS"))
				code := `import socket,selectors,struct,sys
sel=selectors.DefaultSelector()
for kind in [socket.SOCK_DGRAM,socket.SOCK_STREAM]:
 s=socket.socket(type=kind);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('10.85.1.27',int(sys.argv[1])))
 if kind==socket.SOCK_STREAM:s.listen()
 sel.register(s,selectors.EVENT_READ)
def answer(q):return q[:2]+struct.pack('!HHHHH',0x8180,1,1,0,0)+q[12:]+bytes.fromhex('c00c000100010000003c0004')+socket.inet_aton('10.85.1.27')
while True:
 for key,_ in sel.select():
  s=key.fileobj
  if s.type==socket.SOCK_DGRAM:
   q,a=s.recvfrom(4096);s.sendto(answer(q),a)
  else:
   c,a=s.accept()
   with c,c.makefile('rb') as f:
    n=int.from_bytes(f.read(2),'big');q=f.read(n);out=answer(q);c.sendall(len(out).to_bytes(2,'big')+out)
`
				server := exec.Command("ip", "netns", "exec", "backend", "python3", "-c", code, port)
				require.NoError(t, server.Start())
				t.Cleanup(func() { _ = server.Process.Kill(); _ = server.Wait() })
				require.Eventually(t, func() bool {
					out, _ := exec.Command("ip", "netns", "exec", "backend", "ss", "-lnut").Output()
					return strings.Count(string(out), "10.85.1.27:"+port) >= 2
				}, 3*time.Second, 20*time.Millisecond)
				query := func(proto string) error {
					c, err := net.DialTimeout(proto, "10.96.0.10:"+port, time.Second)
					if err != nil {
						return err
					}
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(time.Second))
					q, _ := hex.DecodeString("12340100000100000000000007736572766963650672657669657704746573740000010001")
					wire := q
					if proto == "tcp" {
						wire = append([]byte{0, byte(len(q))}, q...)
					}
					if _, err = c.Write(wire); err != nil {
						return err
					}
					var a []byte
					if proto == "tcp" {
						size := make([]byte, 2)
						if _, err = io.ReadFull(c, size); err != nil {
							return err
						}
						a = make([]byte, int(size[0])*256+int(size[1]))
						_, err = io.ReadFull(c, a)
					} else {
						a = make([]byte, 4096)
						var n int
						n, err = c.Read(a)
						a = a[:n]
					}
					if err != nil {
						return err
					}
					if len(a) < 12 || !bytes.Equal(a[:2], q[:2]) || !bytes.Equal(a[len(a)-4:], net.ParseIP("10.85.1.27").To4()) {
						return fmt.Errorf("unexpected DNS response: %x", a)
					}
					return nil
				}
				for _, proto := range []string{"udp", "tcp"} {
					require.NoError(t, query(proto), "baseline "+proto)
					t.Log("BASELINE", proto, "10.85.1.27")
				}
				snapshot, err := readIPTablesServiceDNS()
				require.NoError(t, err)
				if !marked {
					require.NotEmpty(t, snapshot.destinations)
				}
				n := &NativeTun{ipvsDNSBypass: &autoRouteIPVSDNSBypass{observed: snapshot.destinations, observedServices: snapshot.services}}
				runTestIP(t, "link", "add", "test-tun", "type", "dummy")
				runTestIP(t, "addr", "add", "198.18.0.1/30", "dev", "test-tun")
				runTestIP(t, "link", "set", "test-tun", "up")
				if marked {
					runTestIP(t, "route", "add", "default", "dev", "test-tun", "table", "2022")
					runTestIP(t, "rule", "add", "pref", "9000", "fwmark", fmt.Sprintf("%#x", DefaultAutoRedirectInputMark), "lookup", "2022")
				} else {
					runTestIP(t, "route", "add", "10.96.0.10/32", "dev", "test-tun")
				}
				monitor, err := NewNetworkUpdateMonitor(logger.NOP())
				require.NoError(t, err)
				defer monitor.Close()
				require.NoError(t, monitor.Start())
				var include, exclude []*netipx.IPSet
				if marked {
					var b netipx.IPSetBuilder
					b.AddPrefix(netip.MustParsePrefix("0.0.0.0/0"))
					set, err := b.IPSet()
					require.NoError(t, err)
					include = []*netipx.IPSet{set}
				}
				redirect, err := NewAutoRedirect(AutoRedirectOptions{
					TunOptions: &Options{Name: "test-tun", AutoRoute: true, AutoRedirectMarkMode: marked, AutoRedirectInputMark: DefaultAutoRedirectInputMark, AutoRedirectOutputMark: DefaultAutoRedirectOutputMark, Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}, DNSMode: DNSModeHijack},
					TableName:  "review", Context: context.Background(), Logger: logger.NOP(),
					NetworkMonitor: monitor, InterfaceFinder: control.NewDefaultInterfaceFinder(),
					CustomRedirectPort: func() int { return 12345 }, DisableNFTables: backend == "legacy",
					RouteAddressSet: &include, RouteExcludeAddressSet: &exclude,
					ServiceDNSAddresses: n.ServiceDNSAddresses, ServiceDNSDestinations: n.ServiceDNSDestinations, ServiceDNSBackends: n.ServiceDNSBackends,
				})
				require.NoError(t, err)
				r := redirect.(*autoRedirect)
				require.Equal(t, backend != "legacy", r.useNFTables)
				require.NoError(t, r.Start())
				defer r.Close()
				var failed []string
				for _, proto := range []string{"udp", "tcp"} {
					if err := query(proto); err != nil {
						failed = append(failed, proto+": "+err.Error())
						t.Log("WITH_REDIRECT_FAILED", proto, err)
					}
				}
				dump, err := exec.Command(path+"-save", "-c", "-t", "nat").CombinedOutput()
				require.NoError(t, err)
				t.Log(string(dump))
				require.NoError(t, r.Close())
				for _, proto := range []string{"udp", "tcp"} {
					require.NoError(t, query(proto), "cleanup "+proto)
					t.Log("AFTER_CLEANUP", proto, "10.85.1.27")
				}
				require.Empty(t, failed, "host traffic must reach the original Service backend")
			})
		})
	}
}

func TestMarkedNativeWorkloadUDPKeepsForwardingMarks(t *testing.T) {
	runCalicoIntegration(t, func() {
		setupForwardingPeers(t, "cali-pod")
		runTestIP(t, "link", "set", "edge0", "down")
		runTestIP(t, "link", "set", "edge0", "name", "cali-client")
		runTestIP(t, "link", "set", "cali-client", "up")
		rules := exec.Command("nft", "-f", "-")
		rules.Stdin = strings.NewReader(`table ip workload_policy {
	chain seed_mark {
		type filter hook prerouting priority mangle; policy accept;
		iifname "cali-client" udp dport 18081 meta mark set 0x10000 ct mark set 0x10000
	}
	chain check_mark {
		type filter hook forward priority filter; policy accept;
		udp dport 18081 meta mark != 0x10000 drop
		udp dport 18081 ct mark != 0x10000 drop
	}
}`)
		out, err := rules.CombinedOutput()
		require.NoError(t, err, string(out))
		server := exec.Command("ip", "netns", "exec", "backend", "python3", "-u", "-c", `import socket
s=socket.socket(type=socket.SOCK_DGRAM)
s.bind(('10.85.1.27',18081))
print('ready',flush=True)
while True:
 data,peer=s.recvfrom(1024);s.sendto(peer[0].encode()+b':'+data,peer)`)
		require.NoError(t, server.Start())
		t.Cleanup(func() { _ = server.Process.Kill(); _ = server.Wait() })
		require.Eventually(t, func() bool {
			out, _ := exec.Command("ip", "netns", "exec", "backend", "ss", "-lnu").Output()
			return strings.Contains(string(out), "10.85.1.27:18081")
		}, 3*time.Second, 20*time.Millisecond)
		exchange := func(token string) {
			out, err := exec.Command("ip", "netns", "exec", "client", "python3", "-c", `import socket,sys
s=socket.socket(type=socket.SOCK_DGRAM);s.settimeout(1)
s.sendto(sys.argv[1].encode(),('10.85.1.27',18081));print(s.recv(1024).decode())`, token).CombinedOutput()
			require.NoError(t, err, string(out))
			require.Equal(t, "192.0.2.2:"+token, strings.TrimSpace(string(out)))
		}
		exchange("before")
		runTestIP(t, "link", "add", "test-tun", "type", "dummy")
		runTestIP(t, "addr", "add", "198.18.0.1/30", "dev", "test-tun")
		runTestIP(t, "link", "set", "test-tun", "up")
		monitor, err := NewNetworkUpdateMonitor(logger.NOP())
		require.NoError(t, err)
		defer monitor.Close()
		require.NoError(t, monitor.Start())
		var include, exclude []*netipx.IPSet
		redirect, err := NewAutoRedirect(AutoRedirectOptions{
			TunOptions: &Options{Name: "test-tun", AutoRoute: true, AutoRedirectMarkMode: true, AutoRedirectInputMark: DefaultAutoRedirectInputMark, AutoRedirectOutputMark: DefaultAutoRedirectOutputMark, Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}},
			TableName:  "review", Context: context.Background(), Logger: logger.NOP(),
			NetworkMonitor: monitor, InterfaceFinder: control.NewDefaultInterfaceFinder(),
			CustomRedirectPort: func() int { return 12345 }, RouteAddressSet: &include, RouteExcludeAddressSet: &exclude,
		})
		require.NoError(t, err)
		r := redirect.(*autoRedirect)
		require.True(t, r.useNFTables)
		require.NoError(t, r.Start())
		defer r.Close()
		exchange("marked")
	})
}
