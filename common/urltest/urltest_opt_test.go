package urltest

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type countingDialer struct {
	N.Dialer
	dialCount atomic.Int32
}

func (d *countingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.dialCount.Add(1)
	return (&net.Dialer{}).DialContext(ctx, network, destination.String())
}

type multiplexCountingDialer struct {
	countingDialer
}

func (d *multiplexCountingDialer) Type() string              { return C.TypeVLESS }
func (d *multiplexCountingDialer) Tag() string               { return "mux" }
func (d *multiplexCountingDialer) Network() []string         { return []string{N.NetworkTCP} }
func (d *multiplexCountingDialer) Dependencies() []string    { return nil }
func (d *multiplexCountingDialer) MultiplexEnabled() bool    { return true }

func TestContextOptionsDefaultsAndOverrides(t *testing.T) {
	base := context.Background()
	require.True(t, UnifiedDelayFromContext(base))
	require.True(t, UnifiedDelayFromContext(nil))
	if C.IsAndroid {
		require.Equal(t, 24, ConcurrencyFromContext(base))
	} else {
		require.Equal(t, 64, ConcurrencyFromContext(base))
	}

	defaultCtx := ContextWithOptions(base, nil, 0)
	require.True(t, UnifiedDelayFromContext(defaultCtx))
	if C.IsAndroid {
		require.Equal(t, 24, ConcurrencyFromContext(defaultCtx))
	} else {
		require.Equal(t, 64, ConcurrencyFromContext(defaultCtx))
	}

	disabled := false
	customCtx := ContextWithOptions(base, &disabled, 12)
	require.False(t, UnifiedDelayFromContext(customCtx))
	require.Equal(t, 12, ConcurrencyFromContext(customCtx))
}

func TestUnifiedDelayDefaultAndDisabled(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			time.Sleep(120 * time.Millisecond)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	dialer := &countingDialer{}
	delay, err := URLTest(context.Background(), server.URL, dialer)
	require.NoError(t, err)
	require.EqualValues(t, 2, hits.Load())
	require.EqualValues(t, 1, dialer.dialCount.Load())
	require.GreaterOrEqual(t, delay, uint16(1))
	require.Less(t, delay, uint16(80))

	hits.Store(0)
	dialer.dialCount.Store(0)
	disabledCtx := ContextWithUnifiedDelay(context.Background(), false)
	delay, err = URLTest(disabledCtx, server.URL, dialer)
	require.NoError(t, err)
	require.EqualValues(t, 1, hits.Load())
	require.EqualValues(t, 1, dialer.dialCount.Load())
	require.GreaterOrEqual(t, delay, uint16(100))
}

func TestUnifiedDelayFallbackOnClosedConnection(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	dialer := &countingDialer{}
	delay, err := URLTest(context.Background(), server.URL, dialer)
	require.NoError(t, err)
	require.EqualValues(t, 1, hits.Load())
	require.GreaterOrEqual(t, delay, uint16(1))
}

func TestUnifiedDelaySkipsRedundantMultiplexWarmup(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	dialer := &multiplexCountingDialer{}
	delay, err := URLTest(context.Background(), server.URL, dialer)
	require.NoError(t, err)
	require.GreaterOrEqual(t, delay, uint16(1))
	require.EqualValues(t, 1, dialer.dialCount.Load())

	dialer.dialCount.Store(0)
	delay, err = URLTest(ContextWithUnifiedDelay(context.Background(), false), server.URL, dialer)
	require.NoError(t, err)
	require.GreaterOrEqual(t, delay, uint16(1))
	require.EqualValues(t, 2, dialer.dialCount.Load())
}
