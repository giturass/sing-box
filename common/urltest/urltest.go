package urltest

import (
	"context"
	"crypto/tls"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/sagernet/sing-anytls"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-mux"
	"github.com/sagernet/sing-snell"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/common/observable"
)

type (
	unifiedDelayKey struct{}
	concurrencyKey  struct{}
)

func ContextWithUnifiedDelay(ctx context.Context, enabled bool) context.Context {
	return context.WithValue(ctx, unifiedDelayKey{}, enabled)
}

func UnifiedDelayFromContext(ctx context.Context) bool {
	if ctx == nil {
		return true
	}
	enabled, loaded := ctx.Value(unifiedDelayKey{}).(bool)
	if !loaded {
		return true
	}
	return enabled
}

func ContextWithConcurrency(ctx context.Context, concurrency int) context.Context {
	return context.WithValue(ctx, concurrencyKey{}, concurrency)
}

func ConcurrencyFromContext(ctx context.Context) int {
	if ctx != nil {
		if concurrency, loaded := ctx.Value(concurrencyKey{}).(int); loaded && concurrency > 0 {
			return concurrency
		}
	}
	if C.IsAndroid {
		return 24
	}
	return 64
}

func ContextWithOptions(ctx context.Context, unifiedDelay *bool, concurrency int) context.Context {
	enabled := true
	if unifiedDelay != nil {
		enabled = *unifiedDelay
	}
	ctx = ContextWithUnifiedDelay(ctx, enabled)
	if concurrency > 0 {
		ctx = ContextWithConcurrency(ctx, concurrency)
	}
	return ctx
}

type HistoryStorage struct {
	access       sync.RWMutex
	delayHistory map[string]*adapter.URLTestHistory
	updateHooks  []*observable.Subscriber[struct{}]
}

func NewHistoryStorage() *HistoryStorage {
	return &HistoryStorage{
		delayHistory: make(map[string]*adapter.URLTestHistory),
	}
}

func (s *HistoryStorage) AddUpdateHook(hook *observable.Subscriber[struct{}]) {
	s.access.Lock()
	defer s.access.Unlock()
	s.updateHooks = append(s.updateHooks, hook)
}

func (s *HistoryStorage) NotifyUpdated() {
	s.access.RLock()
	defer s.access.RUnlock()
	s.notifyUpdated()
}

func (s *HistoryStorage) LoadURLTestHistory(tag string) *adapter.URLTestHistory {
	if s == nil {
		return nil
	}
	s.access.RLock()
	defer s.access.RUnlock()
	return s.delayHistory[tag]
}

func (s *HistoryStorage) DeleteURLTestHistory(tag string) {
	s.access.Lock()
	delete(s.delayHistory, tag)
	s.notifyUpdated()
	s.access.Unlock()
}

func (s *HistoryStorage) DeleteURLTestHistorySilent(tag string) {
	s.access.Lock()
	delete(s.delayHistory, tag)
	s.access.Unlock()
}

func (s *HistoryStorage) StoreURLTestHistory(tag string, history *adapter.URLTestHistory) {
	s.access.Lock()
	s.delayHistory[tag] = history
	s.notifyUpdated()
	s.access.Unlock()
}

func (s *HistoryStorage) StoreURLTestHistorySilent(tag string, history *adapter.URLTestHistory) {
	s.access.Lock()
	s.delayHistory[tag] = history
	s.access.Unlock()
}

func (s *HistoryStorage) UpdateURLTestHistory(stored map[string]*adapter.URLTestHistory, deleted []string) {
	s.access.Lock()
	defer s.access.Unlock()
	for _, tag := range deleted {
		delete(s.delayHistory, tag)
	}
	maps.Copy(s.delayHistory, stored)
}

func (s *HistoryStorage) notifyUpdated() {
	for _, updateHook := range s.updateHooks {
		updateHook.Emit(struct{}{})
	}
}

func (s *HistoryStorage) Close() error {
	s.access.Lock()
	defer s.access.Unlock()
	s.updateHooks = nil
	return nil
}

func URLTest(ctx context.Context, link string, detour N.Dialer) (uint16, error) {
	unifiedDelay := UnifiedDelayFromContext(ctx)
	if !unifiedDelay {
		multiplexOutbound, isMultiplexOutbound := common.Cast[adapter.OutboundWithMultiplex](detour)
		if isMultiplexOutbound && multiplexOutbound.MultiplexEnabled() {
			warmContext := adapter.ContextWithKeepSession(ctx)
			warmContext = mux.ContextWithKeepSession(warmContext)
			warmContext = anytls.ContextWithKeepSession(warmContext)
			warmContext = contextWithQUICKeepSession(warmContext)
			warmContext = snell.ContextWithKeepSession(warmContext)
			_, err := urlTest(warmContext, link, detour, false)
			if err != nil {
				return 0, err
			}
		}
	}
	return urlTest(ctx, link, detour, unifiedDelay)
}

func urlTest(ctx context.Context, link string, detour N.Dialer, unifiedDelay bool) (t uint16, err error) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, C.URLTestTimeout)
		defer cancel()
	}
	if link == "" {
		link = "https://www.gstatic.com/generate_204"
	}
	linkURL, err := url.Parse(link)
	if err != nil {
		return
	}
	hostname := linkURL.Hostname()
	port := linkURL.Port()
	if port == "" {
		switch linkURL.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}

	start := time.Now()
	instance, err := detour.DialContext(ctx, "tcp", M.ParseSocksaddrHostPortStr(hostname, port))
	if err != nil {
		return
	}
	defer instance.Close()
	if N.NeedHandshakeForWrite(instance) {
		start = time.Now()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, link, nil)
	if err != nil {
		return
	}
	client := http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return instance, nil
			},
			TLSClientConfig: &tls.Config{
				Time:    ntp.TimeFuncFromContext(ctx),
				RootCAs: adapter.RootPoolFromContext(ctx),
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	resp.Body.Close()
	elapsed := time.Since(start)
	if unifiedDelay {
		secondReq, secondErr := http.NewRequestWithContext(ctx, http.MethodHead, link, nil)
		if secondErr == nil {
			secondStart := time.Now()
			secondResp, secondErr := client.Do(secondReq)
			if secondErr == nil {
				secondResp.Body.Close()
				elapsed = time.Since(secondStart)
			}
		}
	}
	ms := elapsed / time.Millisecond
	if ms <= 0 {
		t = 1
	} else if ms > math.MaxUint16 {
		t = math.MaxUint16
	} else {
		t = uint16(ms)
	}
	return
}
