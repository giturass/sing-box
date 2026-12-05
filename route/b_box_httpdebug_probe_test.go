package route

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/httpdebug"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type captureProbeConn struct {
	net.Conn
	reads   atomic.Int32
	success atomic.Int32
	failure error
}

func (c *captureProbeConn) Read(p []byte) (int, error) {
	c.reads.Add(1)
	return c.Conn.Read(p)
}
func (c *captureProbeConn) ConnHandshakeSuccess(net.Conn) error { c.success.Add(1); return nil }
func (c *captureProbeConn) HandshakeFailure(err error) error    { c.failure = err; return nil }

type captureProbeDialer struct {
	N.Dialer
	conn net.Conn
	err  error
}

func (d captureProbeDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return d.conn, d.err
}

func testBboxHTTPDebugDefaultProbePreservesNativeServerFirstAndFailure(t *testing.T, directory string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pem, err := httpdebug.GenerateCA(key)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := httpdebug.PrepareProcessing(directory, &httpdebug.MITMConfig{Enabled: true, Hosts: []string{"*"}}, nil, nil, pem, key, "UTC")
	if err != nil {
		t.Fatal(err)
	}
	httpdebug.ActivateProcessing(prepared, nil, nil)
	t.Cleanup(httpdebug.StopService)
	ctx := context.Background()
	router := &Router{ctx: ctx}
	manager := NewConnectionManager(ctx, log.NewNOPFactory().Logger())
	defer manager.CloseAll()
	for _, port := range []uint16{22, 25, 110, 143, 3306, 5432} {
		t.Run(strconv.Itoa(int(port)), func(t *testing.T) {
			client, inbound := net.Pipe()
			defer client.Close()
			defer inbound.Close()
			_ = client.SetDeadline(time.Now().Add(3 * time.Second))
			_ = inbound.SetDeadline(time.Now().Add(3 * time.Second))
			probe := &captureProbeConn{Conn: inbound}
			metadata := adapter.InboundContext{Network: "tcp", Destination: M.Socksaddr{Fqdn: "server.test", Port: port}}
			returned, handled := router.routeHTTPDebug(ctx, probe, metadata, nil, nil)
			if handled || returned != probe || probe.reads.Load() != 0 || probe.success.Load() != 0 {
				t.Fatal("default MITM scope read or acknowledged a server-first protocol")
			}
			var closed error
			manager.NewConnection(ctx, captureProbeDialer{err: syscall.ECONNREFUSED}, returned, metadata, func(err error) { closed = err })
			if probe.success.Load() != 0 || !errors.Is(probe.failure, syscall.ECONNREFUSED) || !errors.Is(closed, syscall.ECONNREFUSED) {
				t.Fatalf("native refusal was replaced by tunnel success: success=%d failure=%v close=%v", probe.success.Load(), probe.failure, closed)
			}
		})
	}
	t.Run("SSH-banner-before-client-data", func(t *testing.T) {
		client, inbound := net.Pipe()
		defer client.Close()
		defer inbound.Close()
		remote, server := net.Pipe()
		defer remote.Close()
		defer server.Close()
		_ = client.SetDeadline(time.Now().Add(3 * time.Second))
		_ = inbound.SetDeadline(time.Now().Add(3 * time.Second))
		_ = server.SetDeadline(time.Now().Add(3 * time.Second))
		probe := &captureProbeConn{Conn: inbound}
		metadata := adapter.InboundContext{Network: "tcp", Destination: M.ParseSocksaddr("server.test:22")}
		returned, handled := router.routeHTTPDebug(ctx, probe, metadata, nil, nil)
		if handled || probe.reads.Load() != 0 || probe.success.Load() != 0 {
			t.Fatal("SSH was probed before native routing")
		}
		go manager.NewConnection(ctx, captureProbeDialer{conn: remote}, returned, metadata, nil)
		const banner = "SSH-2.0-fixture\r\n"
		go func() { _, _ = io.WriteString(server, banner) }()
		data := make([]byte, len(banner))
		if _, err := io.ReadFull(client, data); err != nil {
			t.Fatal(err)
		}
		if string(data) != banner || probe.success.Load() != 1 {
			t.Fatalf("native banner lost: %q success=%d", data, probe.success.Load())
		}
	})
}
