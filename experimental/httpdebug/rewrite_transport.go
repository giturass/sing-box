package httpdebug

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"
)

// RewriteDialFunc routes a new host:port through the same sing-box instance.
// There is deliberately no net.Dial fallback for a missing or failed route.
type RewriteDialFunc func(context.Context, string) (net.Conn, error)

func newRewriteTransport(lifetime context.Context, dial RewriteDialFunc, roots *x509.CertPool) *http.Transport {
	transport := newTransport(nil)
	transport.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
		start := time.Now()
		conn, err := bindDialLifetime(lifetime, func(ctx context.Context) (net.Conn, error) { return dial(ctx, address) })(ctx)
		recordDialTiming(ctx, max(0, time.Since(start).Milliseconds()), -1, true)
		return conn, err
	}
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, NextProtos: []string{"http/1.1"}}
	return transport
}

// Profile rules may answer offline or map the URL to another origin. Complete
// the client handshake without opening the original server. Real upstream TLS
// connections follow the profile's MITM verification and HTTP/2 options.
func (e *Engine) openRewriteMITM(ctx context.Context, raw net.Conn, metadata Metadata, dial DialFunc, roots *x509.CertPool) (net.Conn, *http.Transport, Metadata, func(), error) {
	e.tlsOpened.Add(1)
	metadata.CaptureSource, metadata.TLSAdapter = "MITM", "Go crypto/tls"
	client := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName != "" && normalizeHost(hello.ServerName) != normalizeHost(metadata.Host) {
				return nil, errors.New("server name changed after MITM selection")
			}
			certificate, err := e.ca.leafContext(ctx, metadata.Host)
			if err != nil {
				return nil, err
			}
			return &tls.Config{MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true,
				Certificates: []tls.Certificate{*certificate}, NextProtos: e.mitm.httpProtocols()}, nil
		}})
	if err := client.HandshakeContext(ctx); err != nil {
		e.tlsFailed.Add(1)
		failure := fmt.Errorf("Client TLS for %s: %w", metadata.Host, err)
		e.reportError(failure.Error())
		e.recordTLSFailure(metadata, failure)
		return nil, nil, metadata, nil, failure
	}
	state := client.ConnectionState()
	metadata.TLS = &TLSMetadata{
		ServerName:        metadata.Host,
		ClientVersion:     tlsVersion(state.Version),
		ClientCipherSuite: tlsCipherSuite(state.CipherSuite),
		ALPN:              state.NegotiatedProtocol,
	}
	e.plaintextConnections.Add(1)
	var downstream net.Conn = client
	var prime net.Conn
	var primeMu sync.Mutex
	closed := false
	cleanup := func() {
		primeMu.Lock()
		defer primeMu.Unlock()
		closed = true
		if prime != nil {
			prime.Close()
			prime = nil
		}
	}
	metadata.RawTCP = e.mitm.TCP && state.NegotiatedProtocol == ""
	if metadata.RawTCP {
		var http1 bool
		var err error
		downstream, prime, http1, err = e.inspectRewriteTLS(ctx, client, metadata, dial, roots)
		if err != nil {
			return nil, nil, metadata, nil, err
		}
		metadata.RawTCP = !http1
	}

	transport := newTransport(dial)
	protocols := e.mitm.upstreamHTTPProtocols([]string{state.NegotiatedProtocol})
	transport.ForceAttemptHTTP2 = slices.Contains(protocols, "h2")
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: metadata.Host,
		NextProtos: protocols, InsecureSkipVerify: e.mitm.SkipServerCertVerify}
	transport.DialTLSContext = func(callCtx context.Context, _, _ string) (net.Conn, error) {
		primeMu.Lock()
		if closed {
			primeMu.Unlock()
			return nil, net.ErrClosed
		}
		if prime != nil {
			result := prime
			prime = nil
			primeMu.Unlock()
			return result, nil
		}
		primeMu.Unlock()
		conn, connectMS, tlsMS, err := dialUpstreamTLS(ctx, callCtx, dial, metadata.Host, protocols, roots, e.mitm.SkipServerCertVerify)
		recordDialTiming(callCtx, connectMS, tlsMS, true)
		if err != nil {
			e.tlsFailed.Add(1)
			e.reportError(fmt.Sprintf("Rewrite upstream TLS for %s: %v", metadata.Host, err))
		}
		return conn, err
	}
	return downstream, transport, metadata, cleanup, nil
}

// Observe client plaintext concurrently with a speculative origin handshake.
// HTTP can select an offline rule even while the origin is slow or unreachable;
// server-first raw TLS still receives its banner promptly. Every probe is joined
// before either connection is handed to its final protocol handler.
func (e *Engine) inspectRewriteTLS(ctx context.Context, client *tls.Conn, metadata Metadata, dial DialFunc, roots *x509.CertPool) (net.Conn, net.Conn, bool, error) {
	if err := client.SetReadDeadline(time.Now().Add(tlsProbeTimeout)); err != nil {
		return nil, nil, false, err
	}
	stopProbe := context.AfterFunc(ctx, func() { _ = client.SetReadDeadline(time.Now()) })
	defer stopProbe()
	fromClient := make(chan tlsProtocolProbe, 1)
	go func() { fromClient <- probeHTTPRequestLine(client) }()
	type originResult struct {
		conn *tls.Conn
		err  error
	}
	fromOrigin := make(chan originResult, 1)
	handshake, cancel := context.WithCancel(ctx)
	defer cancel()
	// Most HTTP clients send immediately after the client handshake. Avoid even
	// speculative network activity for these offline requests.
	grace := time.NewTimer(100 * time.Millisecond)
	defer grace.Stop()
	var probe tlsProtocolProbe
	var gotClient bool
	select {
	case probe = <-fromClient:
		gotClient = true
	case <-grace.C:
	case <-ctx.Done():
	}
	if gotClient && probe.http1 {
		if err := client.SetReadDeadline(time.Time{}); err != nil {
			return nil, nil, false, err
		}
		return replayTLS(client, probe.data), nil, true, nil
	}
	go func() {
		conn, _, _, err := dialUpstreamTLS(ctx, handshake, dial, metadata.Host, nil, roots, e.mitm.SkipServerCertVerify)
		fromOrigin <- originResult{conn, err}
	}()
	var origin originResult
	if gotClient {
		origin = <-fromOrigin
	} else {
		select {
		case probe = <-fromClient:
			gotClient = true
			if probe.http1 {
				cancel()
			}
			origin = <-fromOrigin
		case origin = <-fromOrigin:
			if origin.err == nil {
				// The origin can be server-first. Join the client probe, then inspect both
				// TLS legs without duplicating any prefetched bytes.
				_ = client.SetReadDeadline(time.Now())
			}
			probe = <-fromClient
			gotClient = true
		}
	}
	if err := client.SetReadDeadline(time.Time{}); err != nil {
		if origin.conn != nil {
			origin.conn.Close()
		}
		return nil, nil, false, err
	}
	if ctx.Err() != nil {
		if origin.conn != nil {
			origin.conn.Close()
		}
		return nil, nil, false, ctx.Err()
	}
	if probe.http1 {
		if origin.conn != nil {
			origin.conn.Close()
		}
		return replayTLS(client, probe.data), nil, true, nil
	}
	if origin.err != nil {
		return nil, nil, false, origin.err
	}
	populateUpstreamTLS(metadata.TLS, origin.conn.ConnectionState())
	return inspectTLSProtocol(ctx, replayTLS(client, probe.data), origin.conn)
}
