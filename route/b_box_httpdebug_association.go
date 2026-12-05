package route

import (
	"context"
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/httpdebug"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type debugAssociationKey struct{}

// A SOCKS UDP association (and several UDP-over-stream inbounds) can carry many
// destinations. Give each destination its own route and QUIC lifetime before
// sniffing; a QUIC close must not close DNS or another origin on the association.
func (r *Router) routeDebugAssociation(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) bool {
	engine := httpdebug.Current()
	if ctx.Value(debugAssociationKey{}) != nil || httpdebug.ProcessingDisabled(ctx) || engine == nil || !engine.H3Enabled() {
		return false
	}
	go serveDebugAssociation(ctx, conn, metadata, onClose, func(childCtx context.Context, child N.PacketConn, childMetadata adapter.InboundContext, closed N.CloseHandlerFunc) {
		r.RoutePacketConnectionEx(context.WithValue(childCtx, debugAssociationKey{}, true), child, childMetadata, closed)
	})
	return true
}

type debugAssociationRoute func(context.Context, N.PacketConn, adapter.InboundContext, N.CloseHandlerFunc)
type debugAssociationPeer struct {
	socket *debugPacketPipe
	cancel context.CancelFunc
}

func serveDebugAssociation(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc, route debugAssociationRoute) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var peersMu, writeMu sync.Mutex
	peers := make(map[M.Socksaddr]*debugAssociationPeer)
	var children sync.WaitGroup
	var readErr error
	for {
		packet := buf.NewPacket()
		destination, err := conn.ReadPacket(packet)
		if err != nil {
			packet.Release()
			readErr = err
			break
		}
		peersMu.Lock()
		peer := peers[destination]
		if peer == nil {
			// Bounded datagram queues retain UDP's drop-on-congestion behavior without
			// letting a stalled origin block every other target in the association.
			left, right := newDebugPacketPipePair(metadata.Source, destination, 64)
			childCtx, childCancel := context.WithCancel(ctx)
			peer = &debugAssociationPeer{socket: left, cancel: childCancel}
			peers[destination] = peer
			child := peer
			children.Add(2)
			go func() {
				defer children.Done()
				data := make([]byte, 65535)
				for {
					n, source, err := left.ReadFrom(data)
					if err != nil {
						return
					}
					response := buf.As(data[:n])
					writeMu.Lock()
					err = conn.WritePacket(response, M.SocksaddrFromNet(source))
					writeMu.Unlock()
					if err != nil {
						cancel()
						return
					}
				}
			}()
			childMetadata := metadata
			childMetadata.Destination = destination
			closed := N.OnceClose(func(error) {
				childCancel()
				_ = right.Close()
				peersMu.Lock()
				if peers[destination] == child {
					delete(peers, destination)
				}
				peersMu.Unlock()
				children.Done()
			})
			go route(childCtx, bufio.NewPacketConn(right), childMetadata, closed)
		}
		data := append([]byte(nil), packet.Bytes()...)
		packet.Release()
		select {
		case peer.socket.write <- debugPipeDatagram{data: data, peer: destination}:
		default:
		}
		peersMu.Unlock()
	}
	cancel()
	_ = conn.Close()
	peersMu.Lock()
	for _, peer := range peers {
		peer.cancel()
		_ = peer.socket.Close()
	}
	peersMu.Unlock()
	children.Wait()
	if onClose != nil {
		onClose(readErr)
	}
}

var _ net.PacketConn = (*debugPacketPipe)(nil)
