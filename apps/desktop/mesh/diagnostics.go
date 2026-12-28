// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Only the local IPC reader consumes these events. Never serialize SDK error
// text, addresses, credentials, certificates, or the contents of a packet.
type setupTrace struct {
	emit         func(any) error
	start, since time.Time
	stage        string
	udp          *punchCounters
	routePolls   int
	seenViaNode  bool
	controlTx    atomic.Uint32
	controlRx    atomic.Uint32
}

type punchCounters struct {
	start                               time.Time
	binds, busy, denied, bindFailures   atomic.Uint32
	stunTx, stunRx, peerTx, peerRx      packetCounter
	stunLimited                         atomic.Uint32
	blockedIP, blockedPort, writeErrors atomic.Uint32
	firstError                          atomic.Uint32
}

type packetCounter struct {
	count   atomic.Uint32
	firstMs atomic.Int64
}

func (c *packetCounter) observe(start time.Time) {
	if c.count.Add(1) == 1 {
		c.firstMs.Store(time.Since(start).Milliseconds())
	}
}

func (c *packetCounter) report(fields map[string]any, name string) {
	n := c.count.Load()
	fields[name] = n
	if n > 0 {
		fields[name+"FirstMs"] = c.firstMs.Load()
	}
}

func (s *punchCounters) socketError(err error) {
	var code syscall.Errno
	if errors.As(err, &code) {
		s.firstError.CompareAndSwap(0, uint32(code))
	}
}

func failureCategory(err error) string {
	switch {
	case errors.Is(err, errAuth):
		return "authentication"
	case errors.Is(err, errProtocol):
		return "protocol"
	case errors.Is(err, errQueueFull):
		return "queue-full"
	case errors.Is(err, errNoFamily):
		return "no-common-family"
	case errors.Is(err, errNoLocal):
		return "no-local-candidate"
	case errors.Is(err, errInvalidPeer):
		return "invalid-peer-candidate"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, os.ErrPermission):
		return "permission"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrClosedPipe), errors.Is(err, net.ErrClosed):
		return "closed"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "unreachable"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	}
	// The pinned SDK wraps several errors as plain text. Classify its
	// stable prefixes here, without exporting any variable part.
	switch message := err.Error(); {
	case strings.HasPrefix(message, "compile embedded EasyTier core:"):
		return "engine-compile"
	case strings.HasPrefix(message, "instantiate embedded EasyTier core:"):
		return "engine-instantiate"
	case strings.HasPrefix(message, "instantiate WASI preview1:"), strings.HasPrefix(message, "instantiate EasyTier host ABI:"):
		return "engine-runtime"
	case strings.HasPrefix(message, "EasyTier RPC api.instance.PeerManageRpc.ListRoute failed:"):
		return "route-rpc"
	case strings.HasPrefix(message, "decode EasyTier RPC "):
		return "rpc-decode"
	case message == "execute EasyTier command on closing instance":
		return "instance-closing"
	default:
		return "other"
	}
}

// The setup goroutine alone advances the stage. Write the marker *before*
// entering a native engine so a process exit still leaves a useful last step.
func (t *setupTrace) enter(stage string) {
	t.record(stage, nil)
}

func (t *setupTrace) record(stage string, fields map[string]any) {
	if t == nil {
		return
	}
	now := time.Now()
	if fields == nil {
		fields = make(map[string]any)
	}
	fields["stage"] = stage
	fields["helperMs"] = now.Sub(t.start).Milliseconds()
	if t.stage != "" {
		fields["previous"] = t.stage
		fields["previousMs"] = now.Sub(t.since).Milliseconds()
	}
	if stage == "route-check" || stage == "direct" || stage == "failed" || stage == "ready" {
		if t.udp != nil || t.controlTx.Load() != 0 || t.controlRx.Load() != 0 {
			fields["controlTx"], fields["controlRx"] = t.controlTx.Load(), t.controlRx.Load()
		}
		if s := t.udp; s != nil {
			fields["routePolls"], fields["seenViaNode"] = t.routePolls, t.seenViaNode
			fields["binds"], fields["busyPorts"] = s.binds.Load(), s.busy.Load()
			fields["bindDenied"], fields["bindFailures"] = s.denied.Load(), s.bindFailures.Load()
			s.stunTx.report(fields, "stunTx")
			s.stunRx.report(fields, "stunRx")
			s.peerTx.report(fields, "peerTx")
			s.peerRx.report(fields, "peerRx")
			fields["stunLimited"] = s.stunLimited.Load()
			fields["blockedIP"], fields["blockedPort"] = s.blockedIP.Load(), s.blockedPort.Load()
			fields["writeErrors"], fields["socketErrno"] = s.writeErrors.Load(), s.firstError.Load()
		}
	}
	t.stage, t.since = stage, now
	_ = t.emit(map[string]any{"kind": "diagnostic", "fields": fields})
}

func (t *setupTrace) failed(err error) {
	if t == nil || t.stage == "ready" {
		return
	}
	fields := map[string]any{"failure": failureCategory(err)}
	var code syscall.Errno
	if errors.As(err, &code) {
		fields["errno"] = uint32(code)
	}
	t.record("failed", fields)
}
