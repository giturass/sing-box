package route

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestBboxHTTPDebugAssociationIsolatesDestinationsAndConnectionClosure(t *testing.T) {
	source := M.ParseSocksaddr("192.0.2.1:12345")
	first := M.ParseSocksaddr("198.51.100.1:443")
	second := M.ParseSocksaddr("198.51.100.2:53")
	client, inbound := newDebugPacketPipe(source, first)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	finished := make(chan struct{})
	firstClosed := make(chan struct{})
	var routes atomic.Int32
	go serveDebugAssociation(ctx, inbound, adapter.InboundContext{Source: source, Destination: first}, func(error) { close(finished) },
		func(childCtx context.Context, child N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
			routes.Add(1)
			defer onClose(nil)
			packets := bufio.NewNetPacketConn(child)
			defer packets.Close()
			stop := context.AfterFunc(childCtx, func() { packets.Close() })
			defer stop()
			payload := make([]byte, 256)
			for {
				n, peer, err := packets.ReadFrom(payload)
				if err != nil {
					return
				}
				if M.SocksaddrFromNet(peer) != metadata.Destination {
					t.Error("a different target entered this QUIC route")
					return
				}
				if string(payload[:n]) == "close" {
					close(firstClosed)
					return
				}
				if _, err = packets.WriteTo(payload[:n], metadata.Destination); err != nil {
					return
				}
			}
		})
	exchange := func(destination M.Socksaddr, text string) {
		t.Helper()
		if _, err := client.WriteTo([]byte(text), destination); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, 256)
		n, peer, err := client.ReadFrom(buffer)
		if err != nil || string(buffer[:n]) != text || M.SocksaddrFromNet(peer) != destination {
			t.Fatalf("association reply %q from %v: %v", buffer[:n], peer, err)
		}
	}
	exchange(first, "quic")
	exchange(second, "dns")
	if routes.Load() != 2 {
		t.Fatalf("destination routes=%d", routes.Load())
	}
	if _, err := client.WriteTo([]byte("close"), first); err != nil {
		t.Fatal(err)
	}
	select {
	case <-firstClosed:
	case <-ctx.Done():
		t.Fatal("first peer did not close")
	}
	exchange(second, "dns-still-live")
	if routes.Load() != 2 {
		t.Fatal("closing QUIC restarted the unrelated DNS route")
	}
	client.Close()
	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal("association did not join child routes")
	}
}
