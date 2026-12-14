package tun

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/sing-tun/internal/gtcpip/header"
	M "github.com/metacubex/sing/common/metadata"
)

type rejectTestHandler struct {
	testHandler
	reject func(source, destination M.Socksaddr) bool
}

func (h *rejectTestHandler) RejectTCPConnection(source, destination M.Socksaddr) bool {
	return h.reject(source, destination)
}

func TestSystemRejectIPv6BeforeNAT(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	device := newMemoryTun()
	defer device.Close()
	source := netip.MustParseAddrPort("[fd00::10]:34567")
	destination := netip.MustParseAddrPort("[2001:db8::1]:443")
	checks := 0
	system := &System{
		tun:              device,
		tcpNat6:          NewNat(ctx, time.Hour),
		inet6Address:     netip.MustParseAddr("fd00::1"),
		inet6NextAddress: netip.MustParseAddr("fd00::2"),
		tcpPort6:         8978,
		handler: &rejectTestHandler{reject: func(from, to M.Socksaddr) bool {
			checks++
			if from != M.SocksaddrFromNetIP(source) || to != M.SocksaddrFromNetIP(destination) {
				t.Fatalf("got original addresses %s → %s, want %s → %s", from, to, source, destination)
			}
			return true
		}},
	}
	makePacket := func(flags header.TCPFlags) header.IPv6 {
		ip := header.IPv6(make([]byte, header.IPv6MinimumSize+header.TCPMinimumSize))
		ip.Encode(&header.IPv6Fields{
			PayloadLength:     header.TCPMinimumSize,
			TransportProtocol: header.TCPProtocolNumber,
			SrcAddr:           source.Addr(),
			DstAddr:           destination.Addr(),
		})
		header.TCP(ip.Payload()).Encode(&header.TCPFields{
			SrcPort:    source.Port(),
			DstPort:    destination.Port(),
			SeqNum:     50,
			DataOffset: header.TCPMinimumSize,
			Flags:      flags,
		})
		return ip
	}
	syn := makePacket(header.TCPFlagSyn)
	if writeBack, err := system.processIPv6TCP(syn, syn.Payload()); writeBack || err != nil {
		t.Fatalf("reject SYN: writeBack %t, error %v", writeBack, err)
	}
	if checks != 1 || len(system.tcpNat6.addrMap) != 0 {
		t.Fatalf("reject SYN: got %d checks and %d NAT entries", checks, len(system.tcpNat6.addrMap))
	}
	reset := header.IPv6(readPacket(t, device)[PacketOffset:])
	tcp := header.TCP(reset.Payload())
	if reset.SourceAddr() != destination.Addr() || reset.DestinationAddr() != source.Addr() ||
		tcp.SourcePort() != destination.Port() || tcp.DestinationPort() != source.Port() ||
		tcp.Flags() != header.TCPFlagRst|header.TCPFlagAck || tcp.AckNumber() != 51 {
		t.Fatalf("invalid reset: %s:%d to %s:%d, flags %s, ack %d",
			reset.SourceAddr(), tcp.SourcePort(), reset.DestinationAddr(), tcp.DestinationPort(), tcp.Flags(), tcp.AckNumber())
	}
	ack := makePacket(header.TCPFlagAck)
	if writeBack, err := system.processIPv6TCP(ack, ack.Payload()); !writeBack || err != nil || checks != 1 {
		t.Fatalf("non-SYN packet: writeBack %t, error %v, %d checks", writeBack, err, checks)
	}
	system.handler = &testHandler{}
	syn = makePacket(header.TCPFlagSyn)
	if writeBack, err := system.processIPv6TCP(syn, syn.Payload()); !writeBack || err != nil {
		t.Fatalf("handler without hook: writeBack %t, error %v", writeBack, err)
	}
}
