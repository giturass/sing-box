package libbox

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/daemon"
)

func TestUIConnectionsApplyEventsKeepsDeltaTotalsAndFinalClose(t *testing.T) {
	store := NewConnections()
	store.ApplyEvents(&ConnectionEvents{batch: &daemon.ConnectionEvents{Events: []*daemon.ConnectionEvent{
		nil,
		{Type: daemon.ConnectionEventType_CONNECTION_EVENT_UPDATE, Id: "unknown", UplinkDelta: 99},
		{Type: daemon.ConnectionEventType_CONNECTION_EVENT_NEW, Id: "proxy", Connection: &daemon.Connection{
			Id: "proxy", OutboundType: "socks", UplinkTotal: 100, DownlinkTotal: 200,
		}},
	}}})
	before := store.Get("proxy")
	store.ApplyEvents(&ConnectionEvents{batch: &daemon.ConnectionEvents{Events: []*daemon.ConnectionEvent{
		{Type: daemon.ConnectionEventType_CONNECTION_EVENT_UPDATE, Id: "proxy", UplinkDelta: 3, DownlinkDelta: 7},
		{Type: daemon.ConnectionEventType_CONNECTION_EVENT_UPDATE, Id: "proxy", UplinkDelta: 5, DownlinkDelta: 11},
	}}})
	updated := store.Get("proxy")
	if updated.Uplink != 5 || updated.Downlink != 11 || updated.UplinkTotal != 108 || updated.DownlinkTotal != 218 {
		t.Fatalf("incremental batch lost traffic or used totals as rates: %+v", updated)
	}
	if before.UplinkTotal != 100 || before.DownlinkTotal != 200 || store.Get("unknown").ID != "" {
		t.Fatal("events changed an earlier snapshot or created a connection without metadata")
	}
	closedAt := time.Now().UnixMilli()
	store.ApplyEvents(&ConnectionEvents{batch: &daemon.ConnectionEvents{Events: []*daemon.ConnectionEvent{
		{Type: daemon.ConnectionEventType_CONNECTION_EVENT_CLOSED, Id: "proxy", ClosedAt: closedAt, Connection: &daemon.Connection{
			Id: "proxy", OutboundType: "socks", Uplink: 9, Downlink: 13, UplinkTotal: 150, DownlinkTotal: 260,
		}},
	}}})
	closed := store.Get("proxy")
	if closed.ClosedAt != closedAt || closed.Uplink != 0 || closed.Downlink != 0 || closed.UplinkTotal != 150 || closed.DownlinkTotal != 260 {
		t.Fatalf("close did not publish final counters and stop rates: %+v", closed)
	}
}

func TestUIConnectionsResetAndExpiryRemoveOnlyStaleRecords(t *testing.T) {
	store := NewConnections()
	now := time.Now().UnixMilli()
	store.ApplyEvents(&ConnectionEvents{batch: &daemon.ConnectionEvents{Events: []*daemon.ConnectionEvent{
		{Type: daemon.ConnectionEventType_CONNECTION_EVENT_NEW, Id: "active", Connection: &daemon.Connection{Id: "active", OutboundType: "socks"}},
		{Type: daemon.ConnectionEventType_CONNECTION_EVENT_CLOSED, Id: "recent", ClosedAt: now, Connection: &daemon.Connection{Id: "recent", OutboundType: "socks"}},
		{Type: daemon.ConnectionEventType_CONNECTION_EVENT_CLOSED, Id: "expired", ClosedAt: now - int64(10*time.Minute/time.Millisecond), Connection: &daemon.Connection{Id: "expired", OutboundType: "socks"}},
	}}})
	if store.Get("expired").ID != "" || store.Get("recent").ID != "recent" || store.Get("active").ID != "active" {
		t.Fatal("retention removed a recent or active connection, or retained an expired connection")
	}
	store.ApplyEvents(nil)
	store.ApplyEvents(&ConnectionEvents{})
	if page := store.Query(ConnectionStateAll, ConnectionSortByDate, "", 0); page.Total != 2 {
		t.Fatal("an absent batch cleared state", page)
	}
	store.ApplyEvents(&ConnectionEvents{batch: &daemon.ConnectionEvents{Reset_: true}})
	if page := store.Query(ConnectionStateAll, ConnectionSortByDate, "", 0); page.Total != 0 || page.HasActive || len(page.Items) != 0 {
		t.Fatal("reset retained previous session state", page)
	}
}

func TestUIConnectionsQueryFiltersDNSAndRetainsActiveStatusAcrossSearch(t *testing.T) {
	store := NewConnections()
	now := time.Now().UnixMilli()
	store.ApplyEvents(&ConnectionEvents{batch: &daemon.ConnectionEvents{Events: []*daemon.ConnectionEvent{
		{Type: daemon.ConnectionEventType_CONNECTION_EVENT_NEW, Id: "dns", Connection: &daemon.Connection{Id: "dns", OutboundType: "dns"}},
		{Type: daemon.ConnectionEventType_CONNECTION_EVENT_NEW, Id: "active", Connection: &daemon.Connection{
			Id: "active", Domain: "Example.COM", Network: "tcp", OutboundType: "socks", CreatedAt: now,
		}},
		{Type: daemon.ConnectionEventType_CONNECTION_EVENT_CLOSED, Id: "closed", ClosedAt: now, Connection: &daemon.Connection{
			Id: "closed", Domain: "archive.test", OutboundType: "socks", CreatedAt: now - 1,
		}},
	}}})
	all := store.Query(ConnectionStateAll, ConnectionSortByDate, "", 0)
	if all.Total != 2 || !all.HasActive || len(all.Items) != 2 || all.Items[0].ID != "active" {
		t.Fatal("DNS was exposed or newest connection ordering was lost", all)
	}
	matched := store.Query(ConnectionStateActive, ConnectionSortByDate, "domain:example network:TCP", 0)
	if matched.Total != 1 || len(matched.Items) != 1 || matched.Items[0].ID != "active" {
		t.Fatal("typed search lost a matching active connection", matched)
	}
	closed := store.Query(ConnectionStateClosed, ConnectionSortByDate, "archive", 1)
	if closed.Total != 1 || len(closed.Items) != 1 || closed.Items[0].ID != "closed" || !closed.HasActive {
		t.Fatal("closed filter discarded state or hid activity elsewhere", closed)
	}
	if empty := store.Query(ConnectionStateAll, ConnectionSortByDate, "absent", 0); empty.Total != 0 || !empty.HasActive {
		t.Fatal("a search without results incorrectly reported no active connections", empty)
	}
}
