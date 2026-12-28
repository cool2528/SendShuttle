// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	et "github.com/easytier/easytier/easytier-go"
	"github.com/easytier/easytier/easytier-go/platform"
)

// EasyTier sees a single datagram link. Host network access, including proxy
// sockets, is intentionally unavailable to the embedded core. The addresses
// below only exist inside the two private stacks, never as system routes.
type directSockets struct {
	mu   sync.Mutex
	link *datagrams
}

func (s *directSockets) ConnectTCP(context.Context, platform.TCPConnectOptions) (net.Conn, error) {
	return nil, os.ErrPermission
}
func (s *directSockets) ListenTCP(_ context.Context, o platform.TCPListenOptions) (net.Listener, error) {
	// The userspace dialer requests one ephemeral source-port reservation.
	// Each stack makes exactly one outgoing connection, so it can be fixed.
	if o.Purpose == platform.TCPListenPortLease {
		return sourcePort{}, nil
	}
	return nil, os.ErrPermission
}

type sourcePort struct{}

func (sourcePort) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (sourcePort) Close() error              { return nil }
func (sourcePort) Addr() net.Addr            { return &net.TCPAddr{IP: net.IPv4zero, Port: 46511} }
func (s *directSockets) BindUDP(_ context.Context, o platform.UDPBindOptions) (net.PacketConn, error) {
	if o.Purpose != platform.UDPBindDirect && o.Purpose != platform.UDPBindPortBoundListener {
		return nil, os.ErrPermission
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.link == nil {
		return nil, os.ErrPermission
	}
	conn := s.link
	s.link = nil
	return conn, nil
}

type datagrams struct {
	net.Conn
	local, remote *net.UDPAddr
}

func (d *datagrams) LocalAddr() net.Addr { return d.local }
func (d *datagrams) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := d.Read(p)
	return n, d.remote, err
}
func (d *datagrams) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr.String() != d.remote.String() {
		return 0, os.ErrPermission
	}
	return d.Write(p)
}

type easyStream struct {
	net.Conn
	host *et.Host
	once sync.Once
}

func (s *easyStream) Close() error {
	var err error
	s.once.Do(func() {
		err = s.Conn.Close()
		s.host.Close(context.Background())
	})
	return err
}

// A new pair gets its own EasyTier network. Only one TCP port is exposed,
// even to the authenticated peer. No TUN, system routes or public relay.
func easyTier(ctx context.Context, stream net.Conn, server bool, name, secret string, startup engineStartup) (net.Conn, error) {
	local := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 11010}
	remote := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 11011}
	b := easyConfig(server, name, secret).SecureMode()
	if server {
		b.AddListeners("udp://0.0.0.0:11010")
	} else {
		local, remote = remote, local
		b.AddPeers("udp://" + remote.String())
	}
	factory := &directSockets{link: &datagrams{stream, local, remote}}
	return startup.startEasyTier(ctx, server, factory, b)
}

// A relay session can open just one kind of socket. The address visible to
// EasyTier is synthetic. No destination from a peer or IPC reaches the dialer.
const gatewayAlias = "192.0.2.3:33355"

type gatewaySockets struct {
	directSockets
	dial func(context.Context) (net.Conn, error)
}

func (s *gatewaySockets) ConnectTCP(ctx context.Context, o platform.TCPConnectOptions) (net.Conn, error) {
	if o.Purpose != platform.TCPConnectManual || o.RemoteAddr.String() != gatewayAlias {
		return nil, os.ErrPermission
	}
	return s.dial(ctx)
}

func dialAkkio(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
		addr, err := netip.ParseAddrPort(address)
		if err != nil || !addr.Addr().IsGlobalUnicast() || addr.Addr().IsPrivate() {
			return os.ErrPermission
		}
		return nil
	}}
	return d.DialContext(ctx, "tcp", "lax.akkio.cc:33355")
}

func viaGateway(ctx context.Context, server bool, name, secret string, dial func(context.Context) (net.Conn, error), trace *setupTrace) (net.Conn, error) {
	// Standard shared gateways use the ordinary EasyTier handshake. The private
	// network remains encrypted and the file stream still requires mutual TLS
	// and a matching code before either side can send file data.
	b := easyConfig(server, name, secret).AddPeers("tcp://" + gatewayAlias)
	return engineStartup{trace: trace}.startEasyTier(ctx, server, &gatewaySockets{dial: dial}, b)
}

func easyConfig(server bool, name, secret string) *et.InstanceConfigBuilder {
	ip := "10.54.0.1/30"
	if !server {
		ip = "10.54.0.2/30"
	}
	return et.NewInstanceConfigBuilder(name).NetworkSecret(secret).Hostname("sendshuttle").
		IPv4(netip.MustParsePrefix(ip)).STUNServers().STUNServersV6().
		P2P(et.P2PPolicy{Disable: true}).HolePunching(et.HolePunchingPolicy{}).Encryption(true)
}

type engineStartup struct {
	trace    *setupTrace
	prepared *preparedEngine
}

type preparedEngine struct {
	host    *et.Host
	sockets *endpointSockets
	elapsed time.Duration
	err     error
}

// An engine has no network instance until CreateInstance. It starts with
// no link. Install precisely one socket policy after both peers agree.
type endpointSockets struct{ platform.SocketFactory }

func newEngine(ctx context.Context, factory platform.SocketFactory) (*et.Host, error) {
	return et.New(ctx, et.Options{Platform: platform.Services{Sockets: factory}})
}

func prepareEngine(ctx context.Context, trace *setupTrace) <-chan preparedEngine {
	trace.enter("endpoint-warmup")
	ready := make(chan preparedEngine)
	go func() {
		start := time.Now()
		sockets := &endpointSockets{&directSockets{}}
		host, err := newEngine(ctx, sockets)
		// Ownership only passes to the setup goroutine on a successful
		// handoff. Cancellation or a failed path agreement releases the host.
		select {
		case ready <- preparedEngine{host, sockets, time.Since(start), err}:
		case <-ctx.Done():
			if host != nil {
				host.Close(context.Background())
			}
		}
	}()
	return ready
}

// Rendezvous only after local startup. Otherwise a fast client can start
// the one-shot discovery handshake while the other core is still loading.
func (s *engineStartup) wait(ctx context.Context, ready <-chan preparedEngine) error {
	s.trace.enter("endpoint-wait")
	select {
	case r := <-ready:
		s.trace.record("endpoint-warmed", map[string]any{"engineMs": r.elapsed.Milliseconds(), "loaded": r.err == nil})
		s.prepared = &r
		return r.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s engineStartup) release() {
	if s.prepared.host != nil {
		s.prepared.host.Close(context.Background())
	}
}

func (s engineStartup) engine(ctx context.Context, factory platform.SocketFactory) (*et.Host, error) {
	if s.prepared == nil {
		return newEngine(ctx, factory)
	}
	s.prepared.sockets.SocketFactory = factory
	host := s.prepared.host
	s.prepared.host = nil // startInstance takes ownership, even on failure.
	return host, nil
}

func (s engineStartup) startInstance(ctx context.Context, factory platform.SocketFactory, b *et.InstanceConfigBuilder, role string) (*et.Host, *et.Instance, error) {
	trace := s.trace
	trace.enter(role + "-config")
	cfg, err := b.Build()
	if err != nil {
		return nil, nil, err
	}
	trace.enter(role + "-engine")
	host, err := s.engine(ctx, factory)
	if err != nil {
		return nil, nil, err
	}
	trace.enter(role + "-create")
	instance, err := host.CreateInstance(ctx, cfg)
	if err == nil {
		trace.enter(role + "-start")
		err = instance.Start(ctx)
	}
	if err != nil {
		host.Close(context.Background())
		return nil, nil, err
	}
	return host, instance, nil
}

func (s engineStartup) startEasyTier(ctx context.Context, server bool, factory platform.SocketFactory, b *et.InstanceConfigBuilder) (net.Conn, error) {
	host, instance, err := s.startInstance(ctx, factory, b, "endpoint")
	if err != nil {
		return nil, err
	}
	s.trace.enter("virtual-tcp")
	return connectInstance(ctx, host, instance, server)
}

func connectInstance(ctx context.Context, host *et.Host, instance *et.Instance, server bool) (net.Conn, error) {
	conn, err := easyConnect(ctx, instance, server)
	if err != nil {
		host.Close(context.Background())
		return nil, err
	}
	return &easyStream{Conn: conn, host: host}, nil
}

func easyConnect(ctx context.Context, instance *et.Instance, server bool) (net.Conn, error) {
	for {
		var err error
		if server {
			var ln net.Listener
			ln, err = instance.Listen("tcp4", ":41357")
			if err == nil {
				stop := context.AfterFunc(ctx, func() { ln.Close() })
				defer stop()
				defer ln.Close()
				return ln.Accept()
			}
		} else {
			var conn net.Conn
			attempt, cancel := context.WithTimeout(ctx, time.Second)
			conn, err = instance.Dial(attempt, "tcp4", "10.54.0.1:41357")
			cancel()
			if err == nil {
				return conn, nil
			}
		}
		if !errors.Is(err, syscall.ENETUNREACH) && !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(60 * time.Millisecond):
		}
	}
}
