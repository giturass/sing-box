//go:build with_quic

package httpdebug

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
)

// Hide cancelCtx's private identity so context.AfterFunc uses this public hook.
// This counts live callback registrations, not goroutines or GC heuristics.
type http3CountingContext struct {
	context.Context
	callbacks atomic.Int32
}

func (c *http3CountingContext) Value(any) any { return nil }
func (c *http3CountingContext) AfterFunc(f func()) func() bool {
	c.callbacks.Add(1)
	release := sync.OnceFunc(func() { c.callbacks.Add(-1) })
	stop := context.AfterFunc(c.Context, func() { release(); f() })
	return func() bool {
		if stop() {
			release()
			return true
		}
		return false
	}
}

type http3LossSocket struct {
	net.PacketConn
	lost atomic.Bool
}

func (s *http3LossSocket) WriteTo(p []byte, peer net.Addr) (int, error) {
	if s.lost.Load() {
		return len(p), nil
	}
	return s.PacketConn.WriteTo(p, peer)
}
func (s *http3LossSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, peer, err := s.PacketConn.ReadFrom(p)
		if err != nil || !s.lost.Load() {
			return n, peer, err
		}
	}
}

func waitHTTP3UpstreamReleased(t *testing.T, upstream *http3Upstream, callbacks *http3CountingContext) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		upstream.mu.Lock()
		remaining := len(upstream.sockets)
		upstream.mu.Unlock()
		if remaining == 0 && (callbacks == nil || callbacks.callbacks.Load() == 0) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("closed QUIC retained %d sockets or lifetime callbacks", remaining)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestHTTP3RepeatedRedialsReleaseSocketsAndLifetimeCallbacks(t *testing.T) {
	certificate, roots := originCertificate(t, "origin.test", false)
	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	transport := &quic.Transport{Conn: raw}
	defer transport.Close()
	listener, err := transport.Listen(&tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h3"}}, debugQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	accepted := make(chan *quic.Conn, 1)
	go func() {
		for {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			select {
			case accepted <- conn:
			case <-ctx.Done():
				return
			}
		}
	}()
	upstream := newHTTP3Upstream(ctx, func(context.Context) (net.PacketConn, net.Addr, error) {
		socket, err := net.ListenPacket("udp", "127.0.0.1:0")
		return socket, raw.LocalAddr(), err
	}, "origin.test", roots, false)
	defer upstream.Close()
	counted := &http3CountingContext{Context: upstream.ctx}
	upstream.ctx = counted
	for index := 0; index < 8; index++ {
		conn, _, _, err := upstream.open(ctx, upstream.transport.TLSClientConfig.Clone(), debugQUICConfig())
		if err != nil {
			t.Fatal(err)
		}
		var peer *quic.Conn
		select {
		case peer = <-accepted:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if counted.callbacks.Load() != 1 {
			t.Fatalf("redial %d retained %d lifetime callbacks", index, counted.callbacks.Load())
		}
		if err = peer.CloseWithError(0, "origin reconnect"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-conn.Context().Done():
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		waitHTTP3UpstreamReleased(t, upstream, counted)
	}
}

func TestHTTP3DefaultHandshakeTimeoutReclaimsUnreachableUpstream(t *testing.T) {
	t.Parallel()
	blackhole, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	var socket net.PacketConn
	var route context.Context
	upstream := newHTTP3Upstream(context.Background(), func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		route = ctx
		var err error
		socket, err = net.ListenPacket("udp", "127.0.0.1:0")
		return socket, blackhole.LocalAddr(), err
	}, "origin.test", nil, true)
	defer upstream.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	started := time.Now()
	_, err = upstream.prime(ctx)
	// No packet arrives from this bound-but-silent UDP peer. quic-go reports
	// HandshakeIdleTimeout as IdleTimeoutError; HandshakeTimeoutError is the
	// separate total handshake limit (twice the idle limit).
	var timeout *quic.IdleTimeoutError
	if !errors.As(err, &timeout) || ctx.Err() != nil {
		t.Fatalf("default QUIC handshake idle timeout did not fire independently: %T %v", err, err)
	}
	if elapsed := time.Since(started); elapsed < debugQUICConfig().HandshakeIdleTimeout || elapsed > 20*time.Second {
		t.Fatalf("handshake idle timeout used an unexpected deadline: %v", elapsed)
	}
	waitHTTP3UpstreamReleased(t, upstream, nil)
	if route.Err() == nil {
		t.Fatal("timed-out handshake retained route context")
	}
	if _, err = socket.WriteTo([]byte("closed"), blackhole.LocalAddr()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("timed-out handshake retained UDP socket: %v", err)
	}
}

func TestHTTP3DefaultIdleTimeoutReclaimsSilentlyLostPeer(t *testing.T) {
	t.Parallel()
	certificate, roots := originCertificate(t, "origin.test", false)
	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	loss := &http3LossSocket{PacketConn: raw}
	transport := &quic.Transport{Conn: loss}
	defer transport.Close()
	listener, err := transport.Listen(&tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h3"}}, debugQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	accepted := make(chan error, 1)
	go func() { _, err := listener.Accept(ctx); accepted <- err }()
	var socket net.PacketConn
	var route context.Context
	upstream := newHTTP3Upstream(context.Background(), func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		route = ctx
		var err error
		socket, err = net.ListenPacket("udp", "127.0.0.1:0")
		return socket, raw.LocalAddr(), err
	}, "origin.test", roots, false)
	defer upstream.Close()
	conn, err := upstream.prime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = <-accepted; err != nil {
		t.Fatal(err)
	}
	// Drop both directions without closing either peer or sending CONNECTION_CLOSE.
	loss.lost.Store(true)
	select {
	case <-conn.Context().Done():
	case <-ctx.Done():
		t.Fatal("default idle timeout did not reclaim lost peer")
	}
	var timeout *quic.IdleTimeoutError
	if !errors.As(context.Cause(conn.Context()), &timeout) {
		t.Fatalf("peer did not expire by idle timeout: %v", context.Cause(conn.Context()))
	}
	waitHTTP3UpstreamReleased(t, upstream, nil)
	if route.Err() == nil {
		t.Fatal("lost peer retained route context")
	}
	if _, err = socket.WriteTo([]byte("closed"), raw.LocalAddr()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("lost peer retained socket: %v", err)
	}
}

func TestHTTP3DefaultAcceptDeadlineReclaimsSilentClient(t *testing.T) {
	t.Parallel()
	e, _, _ := mitmEngine(t, Config{})
	e.mitm.H3 = true
	e.rewrite = rewriteProgram(t, `{"enabled":true,"map_local":[{"pattern":".","data":"offline"}]}`).RewriteProgram
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	closed := make(chan error, 1)
	if !e.HandleQUIC(context.Background(), socket, Metadata{Host: "origin.test", Port: 443, Protocol: "tls", sniffedSNI: true}, nil, nil, nil, func(err error) { closed <- err }) {
		t.Fatal("QUIC handler declined candidate")
	}
	select {
	case err = <-closed:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("silent client did not reach accept deadline: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("silent client retained QUIC listener")
	}
	e.mu.Lock()
	remaining := len(e.packetConnections)
	e.mu.Unlock()
	if remaining != 0 {
		t.Fatal("accept timeout retained engine packet connection")
	}
	if _, err = socket.WriteTo([]byte("closed"), socket.LocalAddr()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("accept timeout retained socket: %v", err)
	}
}
