package tun

import (
	"net"
	"net/netip"
	"reflect"
	"testing"

	"github.com/metacubex/sing/common/control"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

type routeTestFinder struct {
	control.InterfaceFinder
	tun    *control.Interface
	onFind func()
}

func (f routeTestFinder) ByName(name string) (*control.Interface, error) {
	if f.onFind != nil {
		f.onFind()
	}
	if f.tun != nil && f.tun.Name == name {
		return f.tun, nil
	}
	return nil, unix.ENXIO
}

func testIPv4Route(index int, prefix netip.Prefix, gateway netip.Addr) *route.RouteMessage {
	return &route.RouteMessage{
		Index: index,
		Flags: unix.RTF_UP | unix.RTF_GATEWAY | unix.RTF_STATIC,
		Addrs: []route.Addr{
			unix.RTAX_DST:     &route.Inet4Addr{IP: prefix.Addr().As4()},
			unix.RTAX_GATEWAY: &route.Inet4Addr{IP: gateway.As4()},
			unix.RTAX_NETMASK: &route.Inet4Addr{IP: [4]byte(net.CIDRMask(prefix.Bits(), 32))},
		},
	}
}

func TestDarwinRestoreIPv4Routes(t *testing.T) {
	t.Parallel()
	addr := netip.MustParsePrefix("198.18.0.1/30")
	tun := &control.Interface{Name: "utun9", Index: 19, Flags: net.FlagUp, Addresses: []netip.Prefix{addr}}
	m := &defaultInterfaceMonitor{interfaceFinder: routeTestFinder{tun: tun}}
	options := Options{
		Name: tun.Name, AutoRoute: true, InterfaceMonitor: m,
		Inet4Address:             []netip.Prefix{addr},
		Inet4RouteAddress:        []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		Inet4RouteExcludeAddress: []netip.Prefix{netip.MustParsePrefix("192.0.2.64/26")},
		Inet6Address:             []netip.Prefix{netip.MustParsePrefix("fd00::1/126")},
	}
	ranges, err := options.BuildAutoRouteRanges(false)
	if err != nil {
		t.Fatal(err)
	}
	device := &NativeTun{options: options}
	device.registerAutoRoutes(ranges)
	defer device.unregisterAutoRoutes()

	// The physical default, TUN host route and IPv6 routes survived.
	physical := netip.MustParseAddr("203.0.113.1")
	table := []route.Message{
		testIPv4Route(4, netip.MustParsePrefix("0.0.0.0/0"), physical),
		&route.RouteMessage{Index: tun.Index, Flags: unix.RTF_UP | unix.RTF_HOST, Addrs: []route.Addr{&route.Inet4Addr{IP: addr.Addr().As4()}}},
		&route.RouteMessage{Index: tun.Index, Flags: unix.RTF_UP | unix.RTF_GATEWAY | unix.RTF_STATIC, Addrs: []route.Addr{&route.Inet6Addr{}}},
	}
	var added []netip.Prefix
	add := func(prefix netip.Prefix, gateway netip.Addr) error {
		if gateway != addr.Addr() {
			t.Fatalf("unexpected gateway %s", gateway)
		}
		added = append(added, prefix)
		table = append(table, testIPv4Route(tun.Index, prefix, gateway))
		return nil
	}
	m.restoreIPv4Routes(table, add)
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/26"), netip.MustParsePrefix("192.0.2.128/25"), addr.Masked()}
	if !reflect.DeepEqual(added, want) {
		t.Fatalf("restored %v, want %v", added, want)
	}
	added = nil
	// In a Darwin NET_RT_DUMP, x/net/route can decode a nonzero rtm_use
	// counter as Err. The entry still occupies its prefix.
	table[3].(*route.RouteMessage).Err = unix.Errno(225)
	m.restoreIPv4Routes(table, add)
	if len(added) != 0 {
		t.Fatalf("reinstalled intact routes: %v", added)
	}
	// A different interface owns the first prefix globally, but has only
	// an interface-scoped route for the second.
	scoped := testIPv4Route(7, want[1], physical)
	scoped.Flags |= unix.RTF_IFSCOPE
	table = append(table[:3], testIPv4Route(7, want[0], physical), scoped, table[5])
	m.restoreIPv4Routes(table, add)
	if !reflect.DeepEqual(added, want[1:2]) {
		t.Fatalf("restored %v with conflicting route, want %v", added, want[1:2])
	}
}

func TestDarwinAutoRouteOwnership(t *testing.T) {
	t.Parallel()
	addr := netip.MustParsePrefix("198.18.0.1/30")
	prefix := netip.MustParsePrefix("192.0.2.7/32")
	tun := &control.Interface{Name: "utun9", Index: 19, Flags: net.FlagUp, Addresses: []netip.Prefix{addr}}
	m := &defaultInterfaceMonitor{interfaceFinder: routeTestFinder{tun: tun}}
	device := &NativeTun{options: Options{
		Name: tun.Name, AutoRoute: true, InterfaceMonitor: m, Inet4Address: []netip.Prefix{addr},
	}}
	reject := func(p netip.Prefix, g netip.Addr) error {
		t.Fatalf("unexpected add %s via %s", p, g)
		return nil
	}
	register := func() { device.registerAutoRoutes([]netip.Prefix{prefix}) }
	device.options.FileDescriptor = 7
	register()
	m.restoreIPv4Routes(nil, reject)
	device.options.FileDescriptor = 0
	m.underNetworkExtension = true
	register()
	m.restoreIPv4Routes(nil, reject)
	m.underNetworkExtension = false
	device.options.AutoRoute = false
	register()
	m.restoreIPv4Routes(nil, reject)
	device.options.AutoRoute = true
	register()
	tun.Flags = 0
	m.restoreIPv4Routes(nil, reject)
	tun.Flags = net.FlagUp
	tun.Addresses = nil
	m.restoreIPv4Routes(nil, reject)
	tun.Addresses = []netip.Prefix{addr}
	host := &route.RouteMessage{Flags: unix.RTF_HOST, Addrs: []route.Addr{&route.Inet4Addr{IP: prefix.Addr().As4()}}}
	m.restoreIPv4Routes([]route.Message{host}, reject)
	var calls int
	m.restoreIPv4Routes(nil, func(p netip.Prefix, g netip.Addr) error {
		if !m.access.TryLock() {
			t.Fatal("route writes block monitor notifications")
		}
		m.access.Unlock()
		calls++
		return unix.EEXIST
	})
	if calls != 1 {
		t.Fatalf("got %d attempts on EEXIST, want one", calls)
	}
	failed := func(netip.Prefix, netip.Addr) error { return unix.ENOBUFS }
	if !m.restoreIPv4Routes(nil, failed) || m.restoreIPv4Routes(nil, failed) {
		t.Fatal("expected a single follow-up check after repeated failures")
	}
	if m.restoreIPv4Routes(nil, func(netip.Prefix, netip.Addr) error { return nil }) {
		t.Fatal("successful repair requested a retry")
	}
	if !m.restoreIPv4Routes(nil, failed) {
		t.Fatal("subsequent route loss should get its own retry")
	}
	device.unregisterAutoRoutes()
	m.restoreIPv4Routes(nil, reject)
}

func TestDarwinUnregisterDuringRouteCheck(t *testing.T) {
	t.Parallel()
	addr := netip.MustParsePrefix("198.18.0.1/30")
	tun := &control.Interface{Name: "utun9", Flags: net.FlagUp, Addresses: []netip.Prefix{addr}}
	m := &defaultInterfaceMonitor{}
	device := &NativeTun{options: Options{
		Name: tun.Name, AutoRoute: true, InterfaceMonitor: m, Inet4Address: []netip.Prefix{addr},
	}}
	device.registerAutoRoutes([]netip.Prefix{addr.Masked()})
	// Close after the monitor snapshots its devices but before the first add.
	m.interfaceFinder = routeTestFinder{tun: tun, onFind: device.unregisterAutoRoutes}
	m.restoreIPv4Routes(nil, func(netip.Prefix, netip.Addr) error {
		t.Fatal("added route for an unregistered device")
		return nil
	})
}
