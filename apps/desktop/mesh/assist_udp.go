// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/easytier/easytier/easytier-go/platform"
	"github.com/pion/stun/v4"
)

// Only public IPv4 server-reflexive candidates are useful to this UDP path.
var nonPublicV4 = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func public4(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, block := range nonPublicV4 {
		if block.Contains(ip) {
			return false
		}
	}
	return true
}

// Resolve only the host's own STUN list. Give the core numeric addresses and
// enforce that exact list on every outgoing socket, including STUN discovery.
func stunEndpoints(ctx context.Context, servers []string, lookup func(context.Context, string, string) ([]netip.Addr, error)) []netip.AddrPort {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	// A slow first resolver must not consume the entire budget for backups.
	// Preserve the configured order after all the DNS requests have settled.
	var wg sync.WaitGroup
	choices := make([][]netip.AddrPort, len(servers))
	for i, s := range servers {
		u, err := stun.ParseURI("stun:" + s)
		if err != nil {
			continue
		}
		wg.Go(func() {
			ips, err := lookup(ctx, "ip4", u.Host)
			if err != nil {
				return
			}
			for _, ip := range ips {
				if ip = ip.Unmap(); public4(ip) {
					choices[i] = append(choices[i], netip.AddrPortFrom(ip, uint16(u.Port)))
				}
			}
		})
	}
	wg.Wait()
	var result []netip.AddrPort
	for _, candidates := range choices {
		for _, target := range candidates {
			if !slices.Contains(result, target) {
				result = append(result, target)
				break
			}
		}
	}
	return result
}

type punchSockets struct {
	gatewaySockets
	udp           platform.SocketFactory
	peer          netip.Addr
	stun          []netip.AddrPort
	ports         [2]uint16
	requests      atomic.Uint32
	discoveryDone atomic.Bool
	stats         punchCounters
}

const maxDiscoveryRequests = 96

func (s *punchSockets) servers() []string {
	servers := make([]string, len(s.stun))
	for i, addr := range s.stun {
		servers[i] = addr.String()
	}
	return servers
}

func (s *punchSockets) BindUDP(ctx context.Context, o platform.UDPBindOptions) (net.PacketConn, error) {
	switch o.Purpose {
	case platform.UDPBindDirect, platform.UDPBindPortBoundListener, platform.UDPBindHolePunchControl, platform.UDPBindHolePunchCandidate, platform.UDPBindSTUNProbe:
	default:
		s.stats.denied.Add(1)
		return nil, os.ErrPermission
	}
	if o.OnlyV6 || o.Context.IPVersion == platform.IPVersionV6 || (o.LocalAddr != nil && o.LocalAddr.Port != 0) {
		s.stats.denied.Add(1)
		return nil, os.ErrPermission
	}
	o.LocalAddr = &net.UDPAddr{IP: net.IPv4zero}
	low, high := int(s.ports[0]), int(s.ports[1])
	if high < low {
		return nil, errProtocol
	}
	// Winsock returns WSAEADDRINUSE. Go's syscall.EADDRINUSE on
	// Windows is a distinct, synthetic POSIX value.
	busy := syscall.EADDRINUSE
	if runtime.GOOS == "windows" {
		const wsaAddrInUse syscall.Errno = 10048
		busy = wsaAddrInUse
	}
	count := high - low + 1
	first := rand.IntN(count)
	for i := range min(count, 16) {
		o.LocalAddr.Port = low + (first+i)%count
		s.stats.binds.Add(1)
		conn, err := s.udp.BindUDP(ctx, o)
		if errors.Is(err, busy) {
			s.stats.busy.Add(1)
			continue
		}
		if err != nil {
			s.stats.bindFailures.Add(1)
			s.stats.socketError(err)
			return nil, err
		}
		return &punchPacket{PacketConn: conn, policy: s}, nil
	}
	s.stats.bindFailures.Add(1)
	s.stats.socketError(busy)
	return nil, busy
}

type punchPacket struct {
	net.PacketConn
	policy *punchSockets
	// The SDK reuses a punch socket for file traffic. Bound the discovery
	// burst on each such socket independently of the whole session's limit.
	probes atomic.Uint32
}

func udpEndpoint(addr net.Addr) netip.AddrPort {
	a := addr.(*net.UDPAddr).AddrPort()
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// Count observations during discovery only. A packet from the expected
// address is not proof of a verified peer or of a direct route.
func (c *punchPacket) ReadFrom(data []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(data)
	p := c.policy
	if err == nil && !p.discoveryDone.Load() {
		src := udpEndpoint(addr)
		if slices.Contains(p.stun, src) && stun.IsMessage(data[:n]) {
			p.stats.stunRx.observe(p.stats.start)
		} else if src.Addr() == p.peer {
			p.stats.peerRx.observe(p.stats.start)
		}
	}
	return n, addr, err
}

func (c *punchPacket) WriteTo(data []byte, addr net.Addr) (int, error) {
	dst := udpEndpoint(addr)
	p := c.policy
	probe := slices.Contains(p.stun, dst)
	if probe {
		if !stun.IsMessage(data) {
			return 0, os.ErrPermission
		}
		// Drop redundant discovery datagrams locally. An error here would be
		// latched by the SDK's reactor, disabling all subsequent peer writes
		// on this socket. Real I/O errors and policy violations still fail.
		if p.discoveryDone.Load() {
			return len(data), nil
		}
		if c.probes.Add(1) > uint32(6*len(p.stun)) || p.requests.Add(1) > maxDiscoveryRequests {
			p.stats.stunLimited.Add(1)
			return len(data), nil
		}
	} else if dst.Addr() != p.peer {
		p.stats.blockedIP.Add(1)
		return 0, os.ErrPermission
	} else if dst.Port() < 1024 {
		p.stats.blockedPort.Add(1)
		return 0, os.ErrPermission
	}
	n, err := c.PacketConn.WriteTo(data, addr)
	if !p.discoveryDone.Load() {
		switch {
		case err != nil || n != len(data):
			p.stats.writeErrors.Add(1)
			p.stats.socketError(err)
		case probe:
			p.stats.stunTx.observe(p.stats.start)
		default:
			p.stats.peerTx.observe(p.stats.start)
		}
	}
	return n, err
}
