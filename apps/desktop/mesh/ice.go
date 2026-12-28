// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/easytier/easytier/easytier-go/platform/netstd"
	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
)

// The existing room supplies rendezvous. Try a nominated UDP pair before
// requesting EasyTier's own assisted hole punching.
type iceInfo struct {
	User       string   `json:"user"`
	Password   string   `json:"password"`
	Candidates []string `json:"candidates"`
}

type iceOptions struct {
	STUN  []string  `json:"stun"`
	Ports [2]uint16 `json:"ports"`
	Bind  string    `json:"bind"`
}

const maxCandidates = 48

var (
	errNoLocal     = errors.New("no local ICE address")
	errNoFamily    = errors.New("no common ICE address family")
	errInvalidPeer = errors.New("invalid ICE peer")
)

func gather(ctx context.Context, cfg iceOptions) (*ice.Agent, *iceInfo, error) {
	urls := make([]*stun.URI, 0, len(cfg.STUN))
	for _, host := range cfg.STUN {
		u, err := stun.ParseURI("stun:" + host)
		if err != nil {
			return nil, nil, err
		}
		urls = append(urls, u)
	}
	types := []ice.CandidateType{ice.CandidateTypeHost}
	if len(urls) > 0 {
		types = append(types, ice.CandidateTypeServerReflexive)
	}
	options := []ice.AgentOption{
		ice.WithNetworkTypes([]ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6}),
		ice.WithMulticastDNSMode(ice.MulticastDNSModeDisabled),
		ice.WithCandidateTypes(types),
		ice.WithUrls(urls),
		ice.WithSTUNGatherTimeout(1800 * time.Millisecond),
	}
	if cfg.Bind != "" {
		local := net.ParseIP(cfg.Bind)
		if local == nil {
			return nil, nil, errors.New("invalid bind address")
		}
		if local.IsLoopback() {
			options = append(options, ice.WithIncludeLoopback())
		}
		options = append(options, ice.WithIPFilter(local.Equal))
	}
	if cfg.Ports[0] != 0 {
		options = append(options, ice.WithPortRange(cfg.Ports[0], cfg.Ports[1]))
	}
	agent, err := ice.NewAgentWithOptions(options...)
	if err != nil {
		return nil, nil, err
	}
	info, err := localICE(ctx, agent)
	if err != nil {
		agent.Close()
		return nil, nil, err
	}
	return agent, info, nil
}

func localICE(ctx context.Context, agent *ice.Agent) (*iceInfo, error) {
	done := make(chan struct{})
	if err := agent.OnCandidate(func(c ice.Candidate) {
		if c == nil {
			close(done)
		}
	}); err != nil {
		return nil, err
	}
	if err := agent.GatherCandidates(); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-done:
	}
	user, pass, err := agent.GetLocalUserCredentials()
	if err != nil {
		return nil, err
	}
	list, err := agent.GetLocalCandidates()
	if err != nil {
		return nil, err
	}
	info := &iceInfo{User: user, Password: pass}
	for _, c := range list {
		if len(info.Candidates) == maxCandidates {
			break
		}
		info.Candidates = append(info.Candidates, c.Marshal())
	}
	if len(info.Candidates) == 0 {
		return nil, errNoLocal
	}
	return info, nil
}

func addCandidates(agent *ice.Agent, other *iceInfo, loopback bool) error {
	if other == nil || len(other.Candidates) == 0 || len(other.Candidates) > maxCandidates ||
		len(other.User) < 4 || len(other.User) > 256 || len(other.Password) < 22 || len(other.Password) > 256 {
		return errInvalidPeer
	}
	for _, line := range other.Candidates {
		if len(line) > 512 || strings.ContainsAny(line, "\n\r\x00") {
			return errInvalidPeer
		}
		c, err := ice.UnmarshalCandidate(line)
		if err != nil || (c.Type() != ice.CandidateTypeHost && c.Type() != ice.CandidateTypeServerReflexive) ||
			(c.NetworkType() != ice.NetworkTypeUDP4 && c.NetworkType() != ice.NetworkTypeUDP6) ||
			c.Port() < 1024 || c.Port() > 65535 || c.Component() != 1 {
			return errInvalidPeer
		}
		ip, err := netip.ParseAddr(c.Address())
		if err != nil || ip.Zone() != "" || !(ip.IsGlobalUnicast() || (loopback && ip.IsLoopback())) {
			return errInvalidPeer
		}
		if err = agent.AddRemoteCandidate(c); err != nil {
			return err
		}
	}
	return nil
}

func nominate(ctx context.Context, a *ice.Agent, remote *iceInfo, server bool) (net.Conn, error) {
	if server {
		return a.Accept(ctx, remote.User, remote.Password)
	}
	return a.Dial(ctx, remote.User, remote.Password)
}

func (p *peer) connectEasyTier(ctx context.Context, open command, me *identity, exchange func(hello) (hello, error)) (net.Conn, error) {
	p.trace.record("ice-gather", map[string]any{"stunConfigured": len(open.ICE.STUN), "pinned": open.ICE.Bind != ""})
	agent, info, err := gather(ctx, open.ICE)
	if err != nil {
		return nil, err
	}
	// A successful ICE stream takes ownership of the agent. Release the
	// sockets before starting a second stack, including when setup fails.
	defer func() {
		if agent != nil {
			agent.Close()
		}
	}()
	local := inspectCandidates(info)
	p.trace.record("ice-local", local.fields())
	servers := assistServers(ctx, open, local)
	p.trace.record("stun-ready", map[string]any{"stunEndpoints": len(servers)})
	assist := len(servers) > 0
	other, err := exchange(hello{Key: me.key.PublicKey().Bytes(), ICE: info, Assist: assist, Warmup: assist, DirectSync: true})
	if err != nil {
		return nil, err
	}
	p.trace.enter("ice-validate")
	secret, err := me.networkSecret(p.id, other.Key)
	if err != nil {
		return nil, err
	}
	if err = addCandidates(agent, other.ICE, net.ParseIP(open.ICE.Bind).IsLoopback()); err != nil {
		return nil, err
	}
	var sockets *punchSockets
	remote := inspectCandidates(other.ICE)
	if remote.public4.IsValid() && other.Assist && len(servers) > 0 {
		sockets = &punchSockets{udp: netstd.SocketFactory{}, peer: remote.public4, stun: servers, ports: open.ICE.Ports}
	}
	fields := remote.fields()
	fields["peerAssist"] = other.Assist
	fields["peerWarmup"] = other.Warmup
	fields["eligible"] = sockets != nil
	// Both lists are complete (no trickle ICE). No UDP pair can be formed
	// if one endpoint only has IPv4 and the other only has IPv6.
	if !local.overlaps(remote) {
		p.trace.record("ice-check", fields)
		p.trace.record("ice-result", map[string]any{"pairs": 0, "nominated": false, "iceResult": "no-common-family"})
		return nil, errNoFamily
	}
	check := ctx
	startup := engineStartup{trace: p.trace}
	var ready <-chan preparedEngine
	if sockets != nil {
		// Older peers only start loading after agreePath. In mixed pairs
		// both sides keep that order to avoid a one-sided early handshake.
		if other.Warmup {
			ready = prepareEngine(ctx, p.trace)
		}
		var cancel context.CancelFunc
		check, cancel = context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
	}
	p.trace.record("ice-check", fields)
	conn, err := nominate(check, agent, other.ICE, open.Server)
	if errors.Is(err, ice.ErrCanceledByCaller) && check.Err() != nil {
		err = check.Err()
	}
	if p.trace != nil {
		pairs := agent.GetCandidatePairsStats()
		var checks, requests, responses uint64
		for _, pair := range pairs {
			checks += pair.RequestsSent
			requests += pair.RequestsReceived
			responses += pair.ResponsesReceived
		}
		fields := map[string]any{"pairs": len(pairs), "checks": checks, "requests": requests, "responses": responses, "nominated": err == nil}
		if err != nil {
			fields["iceResult"] = failureCategory(err)
		}
		p.trace.record("ice-result", fields)
	}
	name := "ss-" + p.id
	if sockets != nil {
		if ready != nil {
			if e := startup.wait(ctx, ready); e != nil {
				return nil, e
			}
			defer startup.release()
		}
		p.trace.enter("agree-path")
		control := p.roomStream(p.trace)
		defer control.Close()
		stop := context.AfterFunc(ctx, func() { control.Close() })
		defer stop()
		// Nomination can finish at only one end just before the timeout.
		// Agree on one transport before starting either private stack.
		direct, e := agreePath(control, open.Server, err == nil)
		if e != nil {
			return nil, e
		}
		if !direct {
			agent.Close()
			agent = nil
			if e = p.path("assisting"); e != nil {
				return nil, e
			}
			return assistedLink(ctx, control, open.Server, name, secret, sockets, startup)
		}
	}
	if err != nil {
		return nil, err
	}
	// Without agreePath a fast dialer can exhaust its first handshake
	// while the listener is still compiling. Keep ICE checks concurrent
	// and synchronize only after a direct pair has been nominated.
	if sockets == nil && other.DirectSync {
		if err := startup.wait(ctx, prepareEngine(ctx, p.trace)); err != nil {
			return nil, err
		}
		defer startup.release()
		if err := p.syncDirect(ctx, open.Server); err != nil {
			return nil, err
		}
	}
	wire, err := easyTier(ctx, conn, open.Server, name, secret, startup)
	if err == nil {
		agent = nil
	}
	return wire, err
}

func (p *peer) syncDirect(ctx context.Context, server bool) error {
	p.trace.enter("direct-sync")
	if server {
		return p.event(map[string]any{"kind": "signal", "data": map[string]any{
			"kind": "mesh", "hello": map[string]bool{"engineReady": true},
		}})
	}
	// This hint never replaces the peer certificate or the ICE credentials.
	select {
	case msg := <-p.signal:
		if !msg.EngineReady {
			return errProtocol
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type candidateSet struct {
	v4, v6, srflx4, srflx6 int
	public4                netip.Addr
}

func (s candidateSet) overlaps(other candidateSet) bool {
	return s.v4 > 0 && other.v4 > 0 || s.v6 > 0 && other.v6 > 0
}

func (s candidateSet) fields() map[string]any {
	return map[string]any{"candidates": s.v4 + s.v6, "v4": s.v4, "v6": s.v6, "srflx4": s.srflx4, "srflx6": s.srflx6, "hasPublic4": s.public4.IsValid()}
}

// The peer's list has passed addCandidates. Keep the public IP for the
// socket policy only. Export address-family and reflexive totals.
func inspectCandidates(info *iceInfo) candidateSet {
	var s candidateSet
	for _, line := range info.Candidates {
		c, err := ice.UnmarshalCandidate(line)
		if err != nil {
			continue
		}
		switch c.NetworkType() {
		case ice.NetworkTypeUDP4:
			s.v4++
			if c.Type() == ice.CandidateTypeServerReflexive {
				s.srflx4++
				if ip, err := netip.ParseAddr(c.Address()); err == nil && !s.public4.IsValid() && public4(ip) {
					s.public4 = ip
				}
			}
		case ice.NetworkTypeUDP6:
			s.v6++
			if c.Type() == ice.CandidateTypeServerReflexive {
				s.srflx6++
			}
		}
	}
	return s
}

func assistServers(ctx context.Context, open command, local candidateSet) []netip.AddrPort {
	// Keep the full ICE window when the user pins an interface or a range
	// too small to hold the listener and EasyTier's concurrent UDP probes.
	lo, hi := open.ICE.Ports[0], open.ICE.Ports[1]
	if !open.Assist || open.ICE.Bind != "" || (lo != 0 && int(hi)-int(lo)+1 < 8) {
		return nil
	}
	if !local.public4.IsValid() {
		return nil
	}
	return stunEndpoints(ctx, open.ICE.STUN, net.DefaultResolver.LookupNetIP)
}
