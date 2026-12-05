package httpdebug

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing/common"
)

func TestMITMHTTP1UpgradeWithHTTP2Origin(t *testing.T) {
	for _, rewrite := range []bool{false, true} {
		t.Run(map[bool]string{false: "capture", true: "rewrite"}[rewrite], func(t *testing.T) {
			cert, roots := originCertificate(t, "origin.test", false)
			origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 1 || !strings.EqualFold(r.Header.Get("Upgrade"), "bbox-echo") {
					t.Error("Upgrade lost its HTTP/1 transport")
					return
				}
				conn, rw, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: bbox-echo\r\n\r\n")
				_ = rw.Flush()
				payload := make([]byte, 4)
				if _, err = io.ReadFull(rw, payload); err == nil {
					_, _ = conn.Write(payload)
				}
			}))
			origin.EnableHTTP2 = true
			origin.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
			origin.StartTLS()
			defer origin.Close()
			e, _, ca := mitmEngine(t, Config{})
			e.mitm.H2 = true
			if rewrite {
				e.rewrite = rewriteProgram(t, `{"enabled":true,"header_rewrite":[{"pattern":".","phase":"request","operation":"add","header":"X-Test","value":"yes"}]}`).RewriteProgram
			}
			client, _, finished := selectedMITMClient(t, e, origin.Listener.Addr().String(), ca, roots, []string{"http/1.1"})
			_, err := io.WriteString(client, "GET /upgrade HTTP/1.1\r\nHost: origin.test\r\nConnection: Upgrade\r\nUpgrade: bbox-echo\r\n\r\n")
			if err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(client)
			response, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
			if err != nil || response.StatusCode != 101 {
				t.Fatalf("Upgrade failed: %v %v", response, err)
			}
			if _, err = io.WriteString(client, "ping"); err != nil {
				t.Fatal(err)
			}
			payload := make([]byte, 4)
			if _, err = io.ReadFull(reader, payload); err != nil || string(payload) != "ping" {
				t.Fatalf("upgraded stream: %q %v", payload, err)
			}
			client.Close()
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Fatal("upgrade did not close")
			}
		})
	}
}

func TestMITMNoALPNOfflineRewriteDoesNotDialOrigin(t *testing.T) {
	e, _, ca := mitmEngine(t, Config{})
	e.mitm.H2, e.mitm.TCP = true, true
	e.rewrite = rewriteProgram(t, `{"enabled":true,"map_local":[{"pattern":"/offline$","data":"offline"}]}`).RewriteProgram
	client, dials, finished := selectedMITMClient(t, e, "127.0.0.1:1", ca, nil, nil)
	_, err := io.WriteString(client, "GET /offline HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || string(body) != "offline" || dials.Load() != 0 {
		t.Fatalf("offline response %q, dials=%d, error=%v", body, dials.Load(), err)
	}
	client.Close()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("offline connection did not close")
	}
}

type replayHalfConn struct {
	net.Conn
	closedWrite bool
}

func (c *replayHalfConn) CloseWrite() error { c.closedWrite = true; return nil }

func TestMITMReplayRetainsCacheUnwrappingAndHalfClose(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	upstream := &replayHalfConn{Conn: left}
	conn := &replayConn{Conn: upstream, data: []byte("hello")}
	if found, ok := common.Cast[*replayHalfConn](conn); !ok || found != upstream {
		t.Fatal("upstream identity hidden")
	}
	if conn.ReaderReplaceable() || !conn.WriterReplaceable() {
		t.Fatal("cache replacement contract")
	}
	cache := conn.ReadCached()
	if cache == nil || string(cache.Bytes()) != "hello" {
		t.Fatal("cache lost")
	}
	cache.Release()
	if !conn.ReaderReplaceable() {
		t.Fatal("drained cache still blocks native reader")
	}
	if err := conn.CloseWrite(); err != nil || !upstream.closedWrite {
		t.Fatal("half close lost", err)
	}
}

func TestMITMRewriteDialCancellationRetainsConnectionLifetime(t *testing.T) {
	e, _, ca := mitmEngine(t, Config{})
	e.mitm.H2 = true
	raw, inbound, err := mitmTCPPair(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	defer inbound.Close()
	lifetime, cancelLifetime := context.WithCancel(context.Background())
	defer cancelLifetime()
	routeContext := make(chan context.Context, 1)
	cert, roots := originCertificate(t, "origin.test", false)
	dial := func(ctx context.Context) (net.Conn, error) {
		a, b, err := mitmTCPPair(ctx)
		if err != nil {
			return nil, err
		}
		routeContext <- ctx
		go func() {
			server := tls.Server(b, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
			defer server.Close()
			if server.Handshake() == nil {
				_, _ = io.Copy(io.Discard, server)
			}
		}()
		return a, nil
	}
	type opened struct {
		transport *http.Transport
		cleanup   func()
		err       error
	}
	ready := make(chan opened, 1)
	go func() {
		_, transport, _, cleanup, err := e.openRewriteMITM(lifetime, inbound, Metadata{Host: "origin.test", Port: 443, Protocol: "tls"}, dial, roots)
		ready <- opened{transport, cleanup, err}
	}()
	client := tls.Client(raw, &tls.Config{ServerName: "origin.test", RootCAs: ca, NextProtos: []string{"h2"}})
	if err = client.Handshake(); err != nil {
		t.Fatal(err)
	}
	result := <-ready
	if result.err != nil {
		t.Fatal(result.err)
	}
	defer result.cleanup()
	request, cancelRequest := context.WithCancel(context.Background())
	remote, err := result.transport.DialTLSContext(request, "tcp", "")
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	routed := <-routeContext
	cancelRequest()
	if err = routed.Err(); err != nil {
		t.Fatal("request cancellation killed pooled TLS route", err)
	}
	cancelLifetime()
	select {
	case <-routed.Done():
		if !errors.Is(routed.Err(), context.Canceled) {
			t.Fatal(routed.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("route outlived MITM connection")
	}
}

func TestMITMUnknownServerFirstPortsNeedExplicitProbeScope(t *testing.T) {
	config := mitmConfig(t, `{"enabled":true,"hosts":["*"]}`)
	if config.candidate(Metadata{Host: "server.test", Port: 22}) {
		t.Fatal("SSH was probed before connecting")
	}
	if !config.candidate(Metadata{Host: "server.test", Port: 22, Protocol: "tls"}) {
		t.Fatal("already identified TLS was excluded")
	}
	config.Hosts = []string{"server.test:22"}
	if !config.candidate(Metadata{Host: "198.51.100.1", Port: 22}) {
		t.Fatal("explicit port did not enable ClientHello probing")
	}
}
