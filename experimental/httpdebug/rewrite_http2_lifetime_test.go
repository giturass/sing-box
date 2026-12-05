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
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRewriteHTTP2LateTLSConnectionSurvivesCancelledConcurrentStreams(t *testing.T) {
	lifetime, cancelLifetime := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelLifetime()
	clientHello, handshakeRelease, responseRelease := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unblockHandshake := sync.OnceFunc(func() { close(handshakeRelease) })
	unblockResponses := sync.OnceFunc(func() { close(responseRelease) })
	defer unblockHandshake()
	defer unblockResponses()
	entered := make(chan string, 2)
	cert, roots := originCertificate(t, "origin.test", false)
	var hellos atomic.Int32
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Error("concurrent rewrite request did not use HTTP/2")
		}
		if r.URL.Path == "/cancel" {
			io.WriteString(w, "started\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		if r.URL.Path == "/late" {
			t.Error("cancelled request was sent after its delayed TLS handshake")
			return
		}
		entered <- r.URL.Path
		select {
		case <-responseRelease:
			io.WriteString(w, r.URL.Path)
		case <-r.Context().Done():
		}
	}))
	origin.EnableHTTP2 = true
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if hellos.Add(1) == 1 {
			close(clientHello)
			select {
			case <-handshakeRelease:
			case <-hello.Context().Done():
				return nil, hello.Context().Err()
			}
		}
		return nil, nil
	}}
	origin.StartTLS()
	defer func() {
		unblockHandshake()
		unblockResponses()
		cancelLifetime()
		origin.Close()
	}()
	e, _, ca := mitmEngine(t, Config{})
	e.mitm.H2 = true
	raw, inbound, err := mitmTCPPair(lifetime)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	defer inbound.Close()
	routeContexts := make(chan context.Context, 8)
	var dials atomic.Int32
	dial := func(ctx context.Context) (net.Conn, error) {
		dials.Add(1)
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
		if err == nil {
			routeContexts <- ctx
			// Native route sockets close when their route context is cancelled.
			// Model that behavior so a stale request lifetime breaks real streams.
			context.AfterFunc(ctx, func() { conn.Close() })
		}
		return conn, err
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
	downstream := tls.Client(raw, &tls.Config{ServerName: "origin.test", RootCAs: ca, NextProtos: []string{"h2"}})
	if err = downstream.HandshakeContext(lifetime); err != nil {
		t.Fatal(err)
	}
	result := <-ready
	if result.err != nil {
		t.Fatal(result.err)
	}
	defer result.cleanup()
	defer result.transport.CloseIdleConnections()
	result.transport.MaxConnsPerHost = 1
	client := &http.Client{Transport: result.transport, Timeout: 8 * time.Second}
	type outcome struct {
		response *http.Response
		err      error
	}
	start := func(ctx context.Context, path string) (<-chan outcome, <-chan struct{}) {
		queued := make(chan struct{})
		notify := sync.OnceFunc(func() { close(queued) })
		trace := &httptrace.ClientTrace{GetConn: func(string) { notify() }}
		request, requestErr := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, "https://origin.test"+path, nil)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		done := make(chan outcome, 1)
		go func() {
			response, err := client.Do(request)
			done <- outcome{response, err}
		}()
		return done, queued
	}
	await := func(done <-chan outcome) outcome {
		t.Helper()
		select {
		case value := <-done:
			return value
		case <-lifetime.Done():
			t.Fatal("HTTP/2 request did not finish", lifetime.Err())
			return outcome{}
		}
	}
	lateCtx, cancelLate := context.WithCancel(lifetime)
	defer cancelLate()
	late, _ := start(lateCtx, "/late")
	select {
	case <-clientHello:
	case <-lifetime.Done():
		t.Fatal("upstream TLS never reached the delayed handshake")
	}
	cancelCtx, cancelStream := context.WithCancel(lifetime)
	defer cancelStream()
	cancelled, queuedCancel := start(cancelCtx, "/cancel")
	one, queuedOne := start(lifetime, "/one")
	two, queuedTwo := start(lifetime, "/two")
	for _, queued := range []<-chan struct{}{queuedCancel, queuedOne, queuedTwo} {
		select {
		case <-queued:
		case <-lifetime.Done():
			t.Fatal("concurrent request never queued for the pending connection")
		}
	}
	cancelLate()
	if lateResult := await(late); !errors.Is(lateResult.err, context.Canceled) {
		if lateResult.response != nil {
			lateResult.response.Body.Close()
		}
		t.Fatalf("pending request did not cancel: %v", lateResult.err)
	}
	unblockHandshake()
	stream := await(cancelled)
	if stream.err != nil {
		t.Fatal("late TLS connection was not reusable", stream.err)
	}
	defer stream.response.Body.Close()
	if line, err := bufio.NewReader(stream.response.Body).ReadString('\n'); err != nil || line != "started\n" || stream.response.ProtoMajor != 2 {
		t.Fatal("cancelled HTTP/2 stream did not start", line, err)
	}
	for range 2 {
		select {
		case <-entered:
		case <-lifetime.Done():
			t.Fatal("sibling streams did not execute concurrently")
		}
	}
	cancelStream()
	stream.response.Body.Close()
	unblockResponses()
	for index, done := range []<-chan outcome{one, two} {
		response := await(done)
		if response.err != nil {
			t.Fatal("one cancelled stream killed its sibling", response.err)
		}
		body, err := io.ReadAll(response.response.Body)
		response.response.Body.Close()
		if err != nil || string(body) != []string{"/one", "/two"}[index] || response.response.ProtoMajor != 2 {
			t.Fatal("concurrent HTTP/2 response changed", string(body), err)
		}
	}
	if dials.Load() != 1 || hellos.Load() != 1 {
		t.Fatalf("streams did not share the late TLS connection: dials=%d hellos=%d", dials.Load(), hellos.Load())
	}
	routeCtx := <-routeContexts
	if routeCtx.Err() != nil {
		t.Fatal("cancelled request retained ownership of the shared route", routeCtx.Err())
	}
	cancelLifetime()
	select {
	case <-routeCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("shared route outlived its MITM connection")
	}
}
