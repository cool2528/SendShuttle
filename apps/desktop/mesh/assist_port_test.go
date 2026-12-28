// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"net"
	"testing"

	"github.com/easytier/easytier/easytier-go/platform"
	"github.com/easytier/easytier/easytier-go/platform/netstd"
)

// Make the first bind collide on loopback regardless of the random starting
// port. Use the real socket factory so we get the host OS's wrapped error.
type busyFirstPort struct {
	netstd.SocketFactory
	busy     *net.UDPAddr
	attempts []int
}

func (s *busyFirstPort) BindUDP(ctx context.Context, o platform.UDPBindOptions) (net.PacketConn, error) {
	s.attempts = append(s.attempts, o.LocalAddr.Port)
	if len(s.attempts) == 1 {
		o.LocalAddr = s.busy
	} else {
		o.LocalAddr = &net.UDPAddr{IP: s.busy.IP}
	}
	return s.SocketFactory.BindUDP(ctx, o)
}

func TestPunchRetriesBusyPort(t *testing.T) {
	occupied, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	factory := &busyFirstPort{busy: occupied.LocalAddr().(*net.UDPAddr)}
	policy := punchSockets{udp: factory, ports: [2]uint16{48328, 48583}}
	c, err := policy.BindUDP(t.Context(), platform.UDPBindOptions{Purpose: platform.UDPBindHolePunchControl})
	if err != nil {
		t.Fatalf("attempted %v: %v", factory.attempts, err)
	}
	defer c.Close()
	if len(factory.attempts) != 2 || factory.attempts[0] == factory.attempts[1] {
		t.Fatalf("expected a retry with a different port, got %v", factory.attempts)
	}
}
