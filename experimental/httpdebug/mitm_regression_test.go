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
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common"
)

func TestMITMHTTP1UpgradeWithHTTP2Origin(t *testing.T) {
	for _, mode := range []string{"capture", "rewrite", "mapped"} {
		t.Run(mode, func(t *testing.T) {
			host := "origin.test"
			if mode == "mapped" {
				host = "mapped.test"
			}
			cert, roots := originCertificate(t, host, false)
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
			if mode == "rewrite" {
				e.rewrite = rewriteProgram(t, `{"enabled":true,"header_rewrite":[{"pattern":".","phase":"request","operation":"add","header":"X-Test","value":"yes"}]}`).RewriteProgram
			}
			var mapDial RewriteDialFunc
			var mappedDials atomic.Int32
			if mode == "mapped" {
				e.rewrite = rewriteProgram(t, `{"enabled":true,"map_remote":[{"pattern":"^https://origin[.]test/upgrade$","replacement":"https://mapped.test/upgrade"}]}`).RewriteProgram
				mapDial = func(ctx context.Context, address string) (net.Conn, error) {
					if address != "mapped.test:443" {
						t.Errorf("unexpected mapped destination: %s", address)
					}
					mappedDials.Add(1)
					return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
				}
			}
			client, originalDials, finished := selectedMITMClient(t, e, origin.Listener.Addr().String(), ca, roots, []string{"http/1.1"}, mapDial)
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
			if mode == "mapped" && (originalDials.Load() != 0 || mappedDials.Load() != 1) {
				t.Fatalf("mapped Upgrade opened wrong routes: original=%d mapped=%d", originalDials.Load(), mappedDials.Load())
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
	for _, kind := range []string{"map-local", "reject", "script-mock"} {
		t.Run(kind, func(t *testing.T) {
			e, _, ca := mitmEngine(t, Config{})
			e.mitm.H2, e.mitm.TCP = true, true
			wantStatus, wantBody := 200, "offline"
			switch kind {
			case "map-local":
				e.rewrite = rewriteProgram(t, `{"enabled":true,"map_local":[{"pattern":"/offline$","data":"offline"}]}`).RewriteProgram
			case "reject":
				e.rewrite = rewriteProgram(t, `{"enabled":true,"url_rewrite":[{"pattern":"/offline$","action":"reject"}]}`).RewriteProgram
				wantStatus, wantBody = 403, "Request rejected by B-box rewrite\n"
			case "script-mock":
				e.scripts = scriptProgram(t, `{"enabled":true,"http":[{"pattern":"/offline$","phase":"request","source":"$done({response:{status:202,body:'offline'}});"}]}`)
				wantStatus = 202
			}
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
			if err != nil || response.StatusCode != wantStatus || string(body) != wantBody || dials.Load() != 0 {
				t.Fatalf("offline response status=%d body=%q, dials=%d, error=%v", response.StatusCode, body, dials.Load(), err)
			}
			client.Close()
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Fatal("offline connection did not close")
			}
		})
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
	for _, rewrite := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary-redial", true: "rewrite"}[rewrite], func(t *testing.T) {
			e, _, ca := mitmEngine(t, Config{})
			e.mitm.H2 = true
			raw, inbound, err := mitmTCPPair(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			defer inbound.Close()
			lifetime, cancelLifetime := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancelLifetime()
			routeContext := make(chan context.Context, 2)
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
				open := e.openMITM
				if rewrite {
					open = e.openRewriteMITM
				}
				_, transport, _, cleanup, err := open(lifetime, inbound, Metadata{Host: "origin.test", Port: 443, Protocol: "tls"}, dial, roots)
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
			if !rewrite {
				prime, err := result.transport.DialTLSContext(context.Background(), "tcp", "")
				if err != nil {
					t.Fatal(err)
				}
				prime.Close()
				<-routeContext // The following call must exercise a new dial, not the primed socket.
			}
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
		})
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

func TestMITMMixedALPNHTTPRedialOffersOnlyHTTP(t *testing.T) {
	certificate, roots := originCertificate(t, "origin.test", false)
	offers := make(chan []string, 2)
	var handshakes atomic.Int32
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.ProtoMajor != 1 {
			t.Errorf("unexpected upstream protocol %s", request.Proto)
		}
		w.Header().Set("Connection", "close") // Force the MITM transport to redial for request two.
		_, _ = io.WriteString(w, "http reply")
	}))
	origin.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		offers <- append([]string(nil), hello.SupportedProtos...)
		protocols := []string{"http/1.1"}
		if handshakes.Add(1) > 1 {
			protocols = []string{"mqtt", "http/1.1"}
		}
		return &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: protocols}, nil
	}}
	origin.StartTLS()
	defer origin.Close()
	e, _, ca := mitmEngine(t, Config{})
	e.mitm.H2, e.mitm.TCP = true, true
	client, dials, finished := selectedMITMClient(t, e, origin.Listener.Addr().String(), ca, roots, []string{"mqtt", "http/1.1"})
	reader := bufio.NewReader(client)
	for range 2 {
		if _, err := io.WriteString(client, "GET /redial HTTP/1.1\r\nHost: origin.test\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != 200 || string(body) != "http reply" {
			t.Fatalf("redial response %q: %v", body, err)
		}
	}
	first, second := <-offers, <-offers
	if strings.Join(first, ",") != "mqtt,http/1.1" || strings.Join(second, ",") != "http/1.1" || dials.Load() != 2 {
		t.Fatalf("mixed ALPN persisted into HTTP redial: offers=%v/%v dials=%d", first, second, dials.Load())
	}
	client.Close()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("redial connection did not close")
	}
}

type replayShortWriter struct{ io.Writer }

func (w replayShortWriter) Write(p []byte) (int, error) {
	n, _ := w.Writer.Write(p[:2])
	return n, io.ErrShortWrite
}

func TestMITMReplayCopyRetainsShortWriteSuffixAndReadFrom(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	conn := &replayConn{Conn: left, data: []byte("hello")}
	_ = left.SetDeadline(time.Now().Add(3 * time.Second))
	_ = right.SetDeadline(time.Now().Add(3 * time.Second))
	var written strings.Builder
	if n, err := conn.WriteTo(replayShortWriter{&written}); n != 2 || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write=%d %v", n, err)
	}
	if conn.ReaderReplaceable() {
		t.Fatal("short write discarded cached suffix")
	}
	go func() { _, _ = io.WriteString(right, " world"); _ = right.Close() }()
	if n, err := conn.WriteTo(&written); err != nil || n != 9 || written.String() != "hello world" {
		t.Fatalf("retry=%d %q %v", n, written.String(), err)
	}

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(3 * time.Second))
	_ = b.SetDeadline(time.Now().Add(3 * time.Second))
	copied := make(chan error, 1)
	go func() { _, err := (&replayConn{Conn: a}).ReadFrom(strings.NewReader("upload")); copied <- err }()
	data := make([]byte, 6)
	if _, err := io.ReadFull(b, data); err != nil || string(data) != "upload" {
		t.Fatalf("ReadFrom=%q %v", data, err)
	}
	if err := <-copied; err != nil {
		t.Fatal(err)
	}
}
