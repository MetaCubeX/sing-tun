package tun

import (
	"context"
	"net/netip"

	"github.com/metacubex/sing/common/control"
	"github.com/metacubex/sing/common/logger"

	"go4.org/netipx"
)

const (
	DefaultAutoRedirectInputMark  = 0x2023
	DefaultAutoRedirectOutputMark = 0x2024
)

type AutoRedirect interface {
	Start() error
	Close() error
	UpdateRouteAddressSet()
	UpdateServiceDNS()
}

type AutoRedirectOptions struct {
	TunOptions             *Options
	ServiceDNSAddresses    func() []netip.Addr
	ServiceDNSDestinations func() []netip.Addr
	ServiceDNSBackends     func() []DNSHijackRule
	Context                context.Context
	Handler                Handler
	Logger                 logger.Logger
	NetworkMonitor         NetworkUpdateMonitor
	InterfaceFinder        control.InterfaceFinder
	TableName              string
	DisableNFTables        bool
	CustomRedirectPort     func() int
	RouteAddressSet        *[]*netipx.IPSet
	RouteExcludeAddressSet *[]*netipx.IPSet
}
