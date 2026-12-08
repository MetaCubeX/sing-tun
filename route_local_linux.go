//go:build linux

package tun

import (
	"strings"

	"github.com/sagernet/netlink"
)

func isLocalWorkloadIngress(link netlink.Link, links []netlink.Link) bool {
	name := link.Attrs().Name
	if link.Type() == "veth" {
		return strings.HasPrefix(name, "cali") || strings.HasPrefix(name, "lxc")
	}
	if link.Type() != "bridge" {
		return false
	}
	var hasWorkload bool
	for _, member := range links {
		if member.Attrs().MasterIndex != link.Attrs().Index {
			continue
		}
		if member.Type() != "veth" {
			return false
		}
		hasWorkload = true
	}
	return hasWorkload
}
