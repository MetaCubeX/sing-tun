//go:build linux

package tun

import (
	"net/netip"
	"sort"
)

// ServiceDNSAddresses reports discovered backends, independently of installed rules.
func (t *NativeTun) ServiceDNSAddresses() []netip.Addr {
	if t.ipvsDNSBypass == nil {
		return nil
	}
	t.ipvsDNSBypass.access.RLock()
	defer t.ipvsDNSBypass.access.RUnlock()
	addresses := make(map[netip.Addr]bool)
	for _, backend := range t.ipvsDNSBypass.observed {
		addresses[backend.endpoint.Addr()] = true
	}
	result := make([]netip.Addr, 0, len(addresses))
	for address := range addresses {
		result = append(result, address)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Less(result[j]) })
	return result
}

// ServiceDNSDestinations includes virtual services and their current backends.
func (t *NativeTun) ServiceDNSDestinations() []netip.Addr {
	addresses := t.ServiceDNSAddresses()
	if t.ipvsDNSBypass == nil {
		return addresses
	}
	t.ipvsDNSBypass.access.RLock()
	defer t.ipvsDNSBypass.access.RUnlock()
	return append(addresses, t.ipvsDNSBypass.observedServices...)
}

func (o *Options) serviceDNSPorts() []uint16 {
	ports := map[uint16]bool{53: true}
	for _, rule := range o.DNSHijack {
		if rule.Address.Port() != 0 {
			ports[rule.Address.Port()] = true
		}
	}
	result := make([]uint16, 0, len(ports))
	for port := range ports {
		result = append(result, port)
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result
}

// ServiceDNSBackends retains listener protocols and ports for reply protection.
func (t *NativeTun) ServiceDNSBackends() []DNSHijackRule {
	if t.ipvsDNSBypass == nil {
		return nil
	}
	t.ipvsDNSBypass.access.RLock()
	defer t.ipvsDNSBypass.access.RUnlock()
	result := make([]DNSHijackRule, 0, len(t.ipvsDNSBypass.observed))
	for _, backend := range t.ipvsDNSBypass.observed {
		network := "udp"
		if backend.protocol == 6 {
			network = "tcp"
		}
		result = append(result, DNSHijackRule{Network: network, Address: backend.endpoint})
	}
	return result
}
