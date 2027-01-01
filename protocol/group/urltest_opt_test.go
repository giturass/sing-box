package group

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/observable"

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

type mockTestOutbound struct {
	tag   string
	delay time.Duration
	fail  bool
	dials atomic.Int32
}

func (o *mockTestOutbound) Type() string           { return C.TypeDirect }
func (o *mockTestOutbound) Tag() string            { return o.tag }
func (o *mockTestOutbound) Network() []string      { return []string{N.NetworkTCP} }
func (o *mockTestOutbound) Dependencies() []string { return nil }
func (o *mockTestOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}
func (o *mockTestOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.dials.Add(1)
	if o.delay > 0 {
		timer := time.NewTimer(o.delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if o.fail {
		return nil, context.DeadlineExceeded
	}
	return (&net.Dialer{}).DialContext(ctx, network, destination.String())
}

type mockTestGroup struct {
	mockTestOutbound
	members []string
}

func (g *mockTestGroup) All() []string                   { return g.members }
func (g *mockTestGroup) Selected(string) adapter.Outbound { return nil }
func (g *mockTestGroup) AttachConnection(io.Closer) func() {
	return func() {}
}

func TestURLTestHighConcurrencyAndStreamingUpdates(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	history := urltest.NewHistoryStorage()
	sub := observable.NewSubscriber[struct{}](16)
	defer sub.Close()
	obs := observable.NewObserver(sub, 16)
	subscription, _, err := obs.Subscribe()
	require.NoError(t, err)
	defer obs.UnSubscribe(subscription)
	history.AddUpdateHook(sub)

	manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
	outbounds := make([]adapter.Outbound, 0, 20)
	for i := range 12 {
		ob := &mockTestOutbound{tag: fmt.Sprintf("slow-%d", i), delay: 800 * time.Millisecond}
		manager.outbounds[ob.Tag()] = ob
		outbounds = append(outbounds, ob)
	}
	for i := range 8 {
		ob := &mockTestOutbound{tag: fmt.Sprintf("fast-%d", i), delay: 10 * time.Millisecond}
		manager.outbounds[ob.Tag()] = ob
		outbounds = append(outbounds, ob)
	}

	ctx := urltest.ContextWithOptions(context.Background(), nil, 0)
	start := time.Now()
	done := make(chan map[string]uint16, 1)
	go func() {
		done <- URLTestOutbounds(ctx, manager, history, log.NewNOPFactory().Logger(), outbounds, server.URL, 0, true)
	}()

	select {
	case <-subscription:
	case <-time.After(400 * time.Millisecond):
		t.Fatal("expected incremental NotifyUpdated before slow nodes finished")
	}

	deadline := time.After(400 * time.Millisecond)
	for {
		fastCount := 0
		for i := range 8 {
			if history.LoadURLTestHistory(fmt.Sprintf("fast-%d", i)) != nil {
				fastCount++
			}
		}
		if fastCount == 8 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("only %d/8 fast nodes finished within 400ms", fastCount)
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}
	require.Less(t, time.Since(start), 500*time.Millisecond)

	result := <-done
	require.Len(t, result, 20)
}

func TestURLTestSessionDeduplication(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	shared := &mockTestOutbound{tag: "shared"}
	groupA := &mockTestGroup{
		mockTestOutbound: mockTestOutbound{tag: "group-a"},
		members:          []string{"shared"},
	}
	groupB := &mockTestGroup{
		mockTestOutbound: mockTestOutbound{tag: "group-b"},
		members:          []string{"shared"},
	}
	manager := &testOutboundManager{
		outbounds: map[string]adapter.Outbound{
			"shared":  shared,
			"group-a": groupA,
			"group-b": groupB,
		},
	}

	history := urltest.NewHistoryStorage()
	ctx := urltest.ContextWithOptions(context.Background(), nil, 0)

	// Run two nested groups referencing the same node directly via urlTestOutbounds.
	// Use a shared session context to also verify URLTestGroup recursion shares one probe.
	urlTestCtx, session := urlTestSessionFromContext(ctx)
	nestedA := &URLTest{
		Adapter: outbound.NewAdapter(C.TypeURLTest, "urltest-a", []string{N.NetworkTCP}, []string{"shared"}),
		group: &URLTestGroup{
			ctx:       urlTestCtx,
			outbound:  manager,
			logger:    log.NewNOPFactory().Logger(),
			outbounds: []adapter.Outbound{shared},
			link:      server.URL,
			interval:  time.Minute,
			history:   history,
		},
		tags: []string{"shared"},
	}
	nestedB := &URLTest{
		Adapter: outbound.NewAdapter(C.TypeURLTest, "urltest-b", []string{N.NetworkTCP}, []string{"shared"}),
		group: &URLTestGroup{
			ctx:       urlTestCtx,
			outbound:  manager,
			logger:    log.NewNOPFactory().Logger(),
			outbounds: []adapter.Outbound{shared},
			link:      server.URL,
			interval:  time.Minute,
			history:   history,
		},
		tags: []string{"shared"},
	}
	_ = session
	result := URLTestOutbounds(urlTestCtx, manager, history, log.NewNOPFactory().Logger(), []adapter.Outbound{groupA, groupB, nestedA, nestedB}, server.URL, 0, true)
	require.GreaterOrEqual(t, result["shared"], uint16(1))
	require.EqualValues(t, 1, shared.dials.Load())
}

func TestURLTestFailureStoresZeroDelayAndSelectSkipsIt(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	history := urltest.NewHistoryStorage()
	sub := observable.NewSubscriber[struct{}](16)
	defer sub.Close()
	obs := observable.NewObserver(sub, 16)
	subscription, _, err := obs.Subscribe()
	require.NoError(t, err)
	defer obs.UnSubscribe(subscription)
	history.AddUpdateHook(sub)

	failed := &mockTestOutbound{tag: "failed", fail: true}
	working := &mockTestOutbound{tag: "working", delay: 100 * time.Millisecond}
	nestedGroup := &URLTest{
		Adapter: outbound.NewAdapter(C.TypeURLTest, "nested-failed", []string{N.NetworkTCP}, []string{"failed"}),
		group: &URLTestGroup{
			ctx:       context.Background(),
			outbound:  &testOutboundManager{outbounds: map[string]adapter.Outbound{"failed": failed}},
			logger:    log.NewNOPFactory().Logger(),
			outbounds: []adapter.Outbound{failed},
			link:      server.URL,
			interval:  time.Hour,
			tolerance: 50,
			history:   history,
		},
		tags: []string{"failed"},
	}
	manager := &testOutboundManager{
		outbounds: map[string]adapter.Outbound{
			"failed":        failed,
			"working":       working,
			"nested-failed": nestedGroup,
		},
	}

	// Pre-seed failed node as previously selected with a stale positive delay.
	history.StoreURLTestHistory("failed", &adapter.URLTestHistory{Time: time.Now().Add(-time.Minute), Delay: 20})
	// Drain initial notification from pre-seed.
	select {
	case <-subscription:
	default:
	}

	testGroup := &URLTestGroup{
		ctx:       context.Background(),
		outbound:  manager,
		logger:    log.NewNOPFactory().Logger(),
		outbounds: []adapter.Outbound{failed, working},
		link:      server.URL,
		interval:  time.Hour,
		tolerance: 50,
		history:   history,
	}
	testGroup.selectedOutboundTCP.Store(failed)

	ctx := urltest.ContextWithOptions(context.Background(), nil, 0)
	result := URLTestOutbounds(ctx, manager, history, log.NewNOPFactory().Logger(), []adapter.Outbound{failed, working, nestedGroup}, server.URL, time.Hour, true)

	// Failed node stores Delay=0 with a non-zero Time and notifies subscribers.
	failedHistory := history.LoadURLTestHistory("failed")
	require.NotNil(t, failedHistory)
	require.False(t, failedHistory.Time.IsZero())
	require.EqualValues(t, 0, failedHistory.Delay)
	select {
	case <-subscription:
	case <-time.After(time.Second):
		t.Fatal("expected NotifyUpdated after failed probe")
	}

	// Result map excludes failed node and nested group whose selected node failed.
	_, hasFailed := result["failed"]
	require.False(t, hasFailed)
	_, hasNested := result["nested-failed"]
	require.False(t, hasNested)
	require.GreaterOrEqual(t, result["working"], uint16(1))

	// Select must skip the Delay=0 node even though it was previously selected.
	selected, ok := testGroup.Select(N.NetworkTCP)
	require.True(t, ok)
	require.Equal(t, "working", selected.Tag())

	// Non-forced re-test must re-dial the failed node while skipping the recently succeeded node.
	failedDialsBefore := failed.dials.Load()
	workingDialsBefore := working.dials.Load()
	URLTestOutbounds(ctx, manager, history, log.NewNOPFactory().Logger(), []adapter.Outbound{failed, working}, server.URL, time.Hour, false)
	require.Greater(t, failed.dials.Load(), failedDialsBefore)
	require.Equal(t, workingDialsBefore, working.dials.Load())
}
