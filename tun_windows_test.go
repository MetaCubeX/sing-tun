package tun

import (
	"reflect"
	"testing"

	"github.com/metacubex/sing-tun/internal/winipcfg"

	"golang.org/x/sys/windows"
)

func TestRestoreDefaultRoutes(t *testing.T) {
	const luid winipcfg.LUID = 1
	const ipv4 = winipcfg.AddressFamily(windows.AF_INET)
	const ipv6 = winipcfg.AddressFamily(windows.AF_INET6)

	for _, tt := range []struct {
		name     string
		families []winipcfg.AddressFamily
		closed   bool
	}{
		{name: "dual stack", families: []winipcfg.AddressFamily{ipv4, ipv6}},
		{name: "IPv4 only", families: []winipcfg.AddressFamily{ipv4}},
		{name: "IPv6 only", families: []winipcfg.AddressFamily{ipv6}},
		{name: "no auto-route defaults"},
		{name: "closed", families: []winipcfg.AddressFamily{ipv4, ipv6}, closed: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rows := map[winipcfg.AddressFamily]winipcfg.MibIPInterfaceRow{
				ipv4: {Family: ipv4, InterfaceLUID: luid, DisableDefaultRoutes: true, Metric: 17, NLMTU: 1500},
				ipv6: {Family: ipv6, InterfaceLUID: luid, DisableDefaultRoutes: true, UseAutomaticMetric: true, Metric: 31, NLMTU: 1400},
			}
			nativeTun := NativeTun{defaultRouteFamilies: tt.families}
			wantWrites := tt.families
			if tt.closed {
				nativeTun.close.Store(1)
				wantWrites = nil
			}
			var writes []winipcfg.AddressFamily
			get := func(gotLUID winipcfg.LUID, family winipcfg.AddressFamily) (*winipcfg.MibIPInterfaceRow, error) {
				if tt.closed || len(tt.families) == 0 {
					t.Fatal("queried IP options without an active default route")
				}
				if gotLUID != luid {
					t.Fatalf("queried LUID %d, want %d", gotLUID, luid)
				}
				row := rows[family]
				return &row, nil
			}
			set := func(row *winipcfg.MibIPInterfaceRow) error {
				want := rows[row.Family]
				want.DisableDefaultRoutes = false
				if *row != want {
					t.Fatal("reapplication changed options other than DisableDefaultRoutes")
				}
				rows[row.Family] = *row
				writes = append(writes, row.Family)
				return nil
			}

			nativeTun.restoreDefaultRoutes(luid, get, set)
			if !reflect.DeepEqual(writes, wantWrites) {
				t.Fatalf("startup writes = %v, want %v", writes, wantWrites)
			}
			writes = nil
			nativeTun.restoreDefaultRoutes(luid, get, set)
			if len(writes) != 0 {
				t.Fatalf("unchanged state caused writes to %v", writes)
			}

			for _, family := range wantWrites {
				row := rows[family]
				row.DisableDefaultRoutes = true
				rows[family] = row
			}
			nativeTun.restoreDefaultRoutes(luid, get, set)
			if !reflect.DeepEqual(writes, wantWrites) {
				t.Fatalf("redial writes = %v, want %v", writes, wantWrites)
			}
		})
	}
}

func TestRestoreDefaultRoutesAfterMissingFamily(t *testing.T) {
	const ipv4 = winipcfg.AddressFamily(windows.AF_INET)
	const ipv6 = winipcfg.AddressFamily(windows.AF_INET6)
	nativeTun := NativeTun{defaultRouteFamilies: []winipcfg.AddressFamily{ipv6, ipv4}}
	get := func(luid winipcfg.LUID, family winipcfg.AddressFamily) (*winipcfg.MibIPInterfaceRow, error) {
		if family == ipv6 {
			return nil, windows.ERROR_NOT_FOUND
		}
		return &winipcfg.MibIPInterfaceRow{Family: family, InterfaceLUID: luid, DisableDefaultRoutes: true}, nil
	}
	var wroteIPv4 bool
	set := func(row *winipcfg.MibIPInterfaceRow) error {
		if row.Family != ipv4 || row.DisableDefaultRoutes {
			t.Fatal("expected only IPv4 default routes to be enabled")
		}
		wroteIPv4 = true
		return nil
	}
	nativeTun.restoreDefaultRoutes(1, get, set)
	if !wroteIPv4 {
		t.Fatal("missing IPv6 row prevented restoring IPv4")
	}
}
