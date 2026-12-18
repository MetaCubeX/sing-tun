package tun

import (
	"errors"
	"net"
	"net/netip"

	"github.com/metacubex/sing/common"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func (t *NativeTun) registerAutoRoutes(ranges []netip.Prefix) {
	m, ok := t.options.InterfaceMonitor.(*defaultInterfaceMonitor)
	if !ok || m == nil || m.underNetworkExtension || t.options.FileDescriptor != 0 || !t.options.AutoRoute || len(t.options.Inet4Address) == 0 {
		return
	}
	m.access.Lock()
	defer m.access.Unlock()
	if m.darwinTuns == nil {
		m.darwinTuns = make(map[*NativeTun]struct{})
	}
	t.routeRanges = ranges
	m.darwinTuns[t] = struct{}{}
}

func (t *NativeTun) unregisterAutoRoutes() {
	if m, ok := t.options.InterfaceMonitor.(*defaultInterfaceMonitor); ok && m != nil {
		m.access.Lock()
		delete(m.darwinTuns, t)
		m.access.Unlock()
		// A check may already have copied this device. Wait for any additions
		// in progress and disarm outstanding checks before closing the utun.
		t.routeAccess.Lock()
		t.routeRanges = nil
		t.routeAccess.Unlock()
	}
}

func (m *defaultInterfaceMonitor) restoreIPv4Routes(messages []route.Message, add func(netip.Prefix, netip.Addr) error) (retry bool) {
	m.access.Lock()
	devices := make([]*NativeTun, 0, len(m.darwinTuns))
	for tun := range m.darwinTuns {
		devices = append(devices, tun)
	}
	m.access.Unlock()
	if len(devices) == 0 {
		return false
	}
	present := ipv4RoutePrefixes(messages)
	for _, tun := range devices {
		iface, err := m.interfaceFinder.ByName(tun.options.Name)
		if err != nil || iface == nil || iface.Flags&net.FlagUp == 0 {
			continue
		}
		gateway := tun.options.Inet4GatewayAddr()
		if !common.Any(iface.Addresses, func(p netip.Prefix) bool { return p.Addr() == gateway }) {
			continue
		}
		var firstErr error
		tun.routeAccess.Lock()
		for _, prefix := range tun.routeRanges {
			if !prefix.Addr().Is4() || present[prefix.Masked()] {
				continue
			}
			err = add(prefix, gateway)
			if err == nil || errors.Is(err, unix.EEXIST) {
				present[prefix.Masked()] = true
			} else if firstErr == nil {
				firstErr = err
			}
		}
		// A failed socket write may not generate a new network event. Request
		// one follow-up snapshot without polling indefinitely on failure.
		if firstErr != nil && !tun.routeRetry {
			retry = true
		}
		tun.routeRetry = firstErr != nil
		tun.routeAccess.Unlock()
		if firstErr != nil && m.logger != nil {
			m.logger.Warn("restore IPv4 routes on ", iface.Name, ": ", firstErr)
		}
	}
	return retry
}

// An unscoped route on any interface already occupies the prefix. An
// interface-scoped route can coexist with the unscoped routes we install.
func ipv4RoutePrefixes(messages []route.Message) map[netip.Prefix]bool {
	present := make(map[netip.Prefix]bool)
	for _, raw := range messages {
		msg, ok := raw.(*route.RouteMessage)
		// This is a routing table dump, not an acknowledgement. On Darwin
		// x/net/route can populate Err from the route's use count.
		if !ok || msg.Flags&unix.RTF_IFSCOPE != 0 || len(msg.Addrs) <= unix.RTAX_DST {
			continue
		}
		dst, ok := msg.Addrs[unix.RTAX_DST].(*route.Inet4Addr)
		if !ok {
			continue
		}
		bits := 32
		if msg.Flags&unix.RTF_HOST == 0 {
			if len(msg.Addrs) <= unix.RTAX_NETMASK {
				continue
			}
			mask, ok := msg.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr)
			if !ok {
				continue
			}
			ones, size := net.IPMask(mask.IP[:]).Size()
			if size != 32 {
				continue
			}
			bits = ones
		}
		present[netip.PrefixFrom(netip.AddrFrom4(dst.IP), bits).Masked()] = true
	}
	return present
}
