//go:build with_quic

package route

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"golang.org/x/net/dns/dnsmessage"
)

func testBboxHTTPDebugAssociationCarriesRealHTTP3AndDNSIndependently(t *testing.T, directory string) {
	certificate, roots, pem, signer, clientRoots := captureQUICCertificates(t)
	prepareCaptureQUIC(t, directory, pem, signer)
	quicOrigin, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer quicOrigin.Close()
	h3Server := &http3.Server{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h3"}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) { _, _ = io.WriteString(w, "association HTTP/3") })}
	defer h3Server.Close()
	go func() { _ = h3Server.Serve(quicOrigin) }()
	dnsOrigin, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsOrigin.Close()
	go func() {
		packet := make([]byte, 2048)
		for {
			n, peer, err := dnsOrigin.ReadFrom(packet)
			if err != nil {
				return
			}
			var message dnsmessage.Message
			if err = message.Unpack(packet[:n]); err != nil {
				t.Error(err)
				return
			}
			message.Response = true
			message.RecursionAvailable = true
			response, err := message.Pack()
			if err != nil {
				t.Error(err)
				return
			}
			if _, err = dnsOrigin.WriteTo(response, peer); err != nil {
				return
			}
		}
	}()
	source := M.ParseSocksaddr("192.0.2.2:4321")
	quicTarget := M.ParseSocksaddr("198.51.100.9:443")
	dnsTarget := M.ParseSocksaddr("198.51.100.10:53")
	metadata := adapter.InboundContext{Network: "udp", Inbound: "mixed", Source: source, Destination: quicTarget,
		ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{"com.test"}}}
	quicOutbound := &captureQUICOutbound{origin: quicOrigin.LocalAddr().(*net.UDPAddr), metadata: make(chan adapter.InboundContext, 2), closed: make(chan struct{})}
	dnsOutbound := &captureQUICOutbound{origin: dnsOrigin.LocalAddr().(*net.UDPAddr), metadata: make(chan adapter.InboundContext, 2), closed: make(chan struct{})}
	router := &Router{ctx: service.ContextWith[adapter.CertificateStore](context.Background(), &captureTestRoots{roots: roots})}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	clientPackets, inbound := newDebugPacketPipe(source, quicTarget)
	defer clientPackets.Close()
	defer inbound.Close()
	finished := make(chan struct{})
	go serveDebugAssociation(ctx, inbound, metadata, func(error) { close(finished) },
		func(childCtx context.Context, child N.PacketConn, childMetadata adapter.InboundContext, closed N.CloseHandlerFunc) {
			if childMetadata.Destination == dnsTarget {
				// The fixture redirects this public target to its localhost server;
				// replies retain the original destination as a real route does.
				fixed := &debugFixedPacketPeer{PacketConn: bufio.NewNetPacketConn(child), peer: dnsTarget}
				dnsOutbound.NewPacketConnection(childCtx, bufio.NewPacketConn(fixed), childMetadata, closed)
				return
			}
			buffers, selected, rejected := debugObserveQUIC(childCtx, child, childMetadata, nil)
			if rejected || selected == nil {
				N.ReleaseMultiPacketBuffer(buffers)
				_ = child.Close()
				closed(errors.New("association did not select HTTP/3"))
				return
			}
			for index := len(buffers) - 1; index >= 0; index-- {
				packet := buffers[index]
				child = bufio.NewCachedPacketConn(child, packet.Buffer, packet.Destination)
				N.PutPacketBuffer(packet)
			}
			if !router.routeQUICDebug(childCtx, child, childMetadata, quicOutbound, selected, closed) {
				_ = child.Close()
				closed(errors.New("association did not handle HTTP/3"))
			}
		})
	transport := &quic.Transport{Conn: clientPackets}
	defer transport.Close()
	conn, err := transport.Dial(ctx, quicTarget, &tls.Config{ServerName: "origin.test", RootCAs: clientRoots, NextProtos: []string{"h3"}}, &quic.Config{HandshakeIdleTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	h3 := &http3.Transport{}
	defer h3.Close()
	client := &http.Client{Transport: h3.NewClientConn(conn), Timeout: 4 * time.Second}
	response, err := client.Get("https://origin.test/association")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.ProtoMajor != 3 || string(body) != "association HTTP/3" {
		t.Fatalf("HTTP/3 response=%q %v", body, err)
	}
	// Register quic-go's non-QUIC queue before sending DNS on the same socket.
	registration, stopRegistration := context.WithCancel(ctx)
	stopRegistration()
	_, _, _ = transport.ReadNonQUICPacket(registration, make([]byte, 2048))
	exchangeDNS := func(id uint16) {
		t.Helper()
		question, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("association.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = clientPackets.WriteTo(question, dnsTarget); err != nil {
			t.Fatal(err)
		}
		packet := make([]byte, 2048)
		n, peer, err := transport.ReadNonQUICPacket(ctx, packet)
		if err != nil {
			t.Fatal(err)
		}
		var answer dnsmessage.Message
		if err = answer.Unpack(packet[:n]); err != nil || !answer.Response || answer.ID != id || M.SocksaddrFromNet(peer) != dnsTarget {
			t.Fatalf("DNS was mixed into QUIC: reply=%+v peer=%v error=%v", answer, peer, err)
		}
	}
	exchangeDNS(0x1234)
	if err = conn.CloseWithError(0, "close only QUIC destination"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-quicOutbound.closed:
	case <-ctx.Done():
		t.Fatal("QUIC route did not close")
	}
	exchangeDNS(0x1235)
	if len(dnsOutbound.metadata) != 1 {
		t.Fatal("closing HTTP/3 restarted the DNS route")
	}
	clientPackets.Close()
	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal("association retained a destination route")
	}
}
