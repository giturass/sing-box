package clashapi

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type testOutboundManager struct {
	adapter.OutboundManager
	outbounds map[string]adapter.Outbound
}

func (m *testOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	ob, ok := m.outbounds[tag]
	return ob, ok
}

func (m *testOutboundManager) Outbounds() []adapter.Outbound {
	list := make([]adapter.Outbound, 0, len(m.outbounds))
	for _, ob := range m.outbounds {
		list = append(list, ob)
	}
	return list
}

type directTestOutbound struct {
	tag   string
	dials atomic.Int32
}

func (o *directTestOutbound) Type() string              { return C.TypeDirect }
func (o *directTestOutbound) Tag() string               { return o.tag }
func (o *directTestOutbound) Network() []string         { return []string{N.NetworkTCP} }
func (o *directTestOutbound) Dependencies() []string    { return nil }
func (o *directTestOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}
func (o *directTestOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.dials.Add(1)
	return (&net.Dialer{}).DialContext(ctx, network, destination.String())
}

type blockingTestOutbound struct {
	tag     string
	started chan struct{}
}

func (o *blockingTestOutbound) Type() string              { return C.TypeDirect }
func (o *blockingTestOutbound) Tag() string               { return o.tag }
func (o *blockingTestOutbound) Network() []string         { return []string{N.NetworkTCP} }
func (o *blockingTestOutbound) Dependencies() []string    { return nil }
func (o *blockingTestOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}
func (o *blockingTestOutbound) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	select {
	case o.started <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

type testOutboundGroup struct {
	directTestOutbound
	members []string
}

func (g *testOutboundGroup) All() []string                                    { return g.members }
func (g *testOutboundGroup) Selected(string) adapter.Outbound                 { return nil }
func (g *testOutboundGroup) AttachConnection(io.Closer) func()                { return func() {} }

func TestGetProxyDelayAllowsHTTP(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/generate_204" {
			hits.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	ob := &directTestOutbound{tag: "node1"}
	history := urltest.NewHistoryStorage()
	server := &Server{
		ctx:            urltest.ContextWithOptions(context.Background(), nil, 0),
		outbound:       &testOutboundManager{outbounds: map[string]adapter.Outbound{"node1": ob}},
		logger:         log.NewNOPFactory().Logger(),
		urlTestHistory: history,
	}

	req := httptest.NewRequest(http.MethodGet, "/proxies/node1/delay?timeout=3000&url="+target.URL+"/generate_204", nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyProxy, adapter.Outbound(ob)))
	rec := httptest.NewRecorder()

	getProxyDelay(server)(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.EqualValues(t, 2, hits.Load())

	var body struct {
		Delay uint16 `json:"delay"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.GreaterOrEqual(t, body.Delay, uint16(1))
}

func TestGetProxyDelayCancelPreservesHistory(t *testing.T) {
	ob := &blockingTestOutbound{
		tag:     "slow",
		started: make(chan struct{}, 1),
	}
	history := urltest.NewHistoryStorage()
	prev := &adapter.URLTestHistory{Time: time.Now(), Delay: 123}
	history.StoreURLTestHistory("slow", prev)

	server := &Server{
		ctx:            urltest.ContextWithOptions(context.Background(), nil, 0),
		outbound:       &testOutboundManager{outbounds: map[string]adapter.Outbound{"slow": ob}},
		logger:         log.NewNOPFactory().Logger(),
		urlTestHistory: history,
	}

	reqCtx, cancel := context.WithCancel(context.Background())
	reqCtx = context.WithValue(reqCtx, CtxKeyProxy, adapter.Outbound(ob))
	req := httptest.NewRequest(http.MethodGet, "/proxies/slow/delay?timeout=5000&url=https://example.com", nil).WithContext(reqCtx)
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		defer close(done)
		getProxyDelay(server)(rec, req)
	}()

	select {
	case <-ob.started:
	case <-time.After(time.Second):
		t.Fatal("proxy delay test did not start")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("proxy delay handler did not exit promptly on cancel")
	}

	got := history.LoadURLTestHistory("slow")
	require.NotNil(t, got)
	require.Equal(t, uint16(123), got.Delay)
}

func TestGetProxyDelayFailureStoresZeroDelay(t *testing.T) {
	ob := &blockingTestOutbound{
		tag:     "timeout-node",
		started: make(chan struct{}, 1),
	}
	history := urltest.NewHistoryStorage()
	history.StoreURLTestHistory("timeout-node", &adapter.URLTestHistory{Time: time.Now().Add(-time.Minute), Delay: 88})

	server := &Server{
		ctx:            urltest.ContextWithOptions(context.Background(), nil, 0),
		outbound:       &testOutboundManager{outbounds: map[string]adapter.Outbound{"timeout-node": ob}},
		logger:         log.NewNOPFactory().Logger(),
		urlTestHistory: history,
	}

	reqCtx := context.WithValue(context.Background(), CtxKeyProxy, adapter.Outbound(ob))
	req := httptest.NewRequest(http.MethodGet, "/proxies/timeout-node/delay?timeout=50&url=https://example.com", nil).WithContext(reqCtx)
	rec := httptest.NewRecorder()

	getProxyDelay(server)(rec, req)
	require.Equal(t, http.StatusGatewayTimeout, rec.Code)

	got := history.LoadURLTestHistory("timeout-node")
	require.NotNil(t, got)
	require.False(t, got.Time.IsZero())
	require.EqualValues(t, 0, got.Delay)
}

func TestGetGroupDelayAllowsHTTP(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/generate_204" {
			hits.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	member := &directTestOutbound{tag: "m1"}
	grp := &testOutboundGroup{
		directTestOutbound: directTestOutbound{tag: "g1"},
		members:            []string{"m1"},
	}
	history := urltest.NewHistoryStorage()
	server := &Server{
		ctx: urltest.ContextWithOptions(context.Background(), nil, 0),
		outbound: &testOutboundManager{outbounds: map[string]adapter.Outbound{
			"m1": member,
			"g1": grp,
		}},
		logger:         log.NewNOPFactory().Logger(),
		urlTestHistory: history,
	}

	req := httptest.NewRequest(http.MethodGet, "/group/g1/delay?timeout=3000&url="+target.URL+"/generate_204", nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyProxy, adapter.Outbound(grp)))
	rec := httptest.NewRecorder()

	getGroupDelay(server)(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.EqualValues(t, 2, hits.Load())

	var result map[string]uint16
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &result))
	require.GreaterOrEqual(t, result["m1"], uint16(1))
}
