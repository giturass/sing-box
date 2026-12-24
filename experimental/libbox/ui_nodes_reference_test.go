//go:build with_wireguard

package libbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func uiNodeTestPeerEndpoint() string {
	return `{"type":"wireguard","tag":"wg","address":["10.0.0.2/32"],"private_key":"` + uiNodeTestKey(1) + `",
		"peers":[{"tag":"one","address":"192.0.2.1","port":51820,"public_key":"` + uiNodeTestKey(2) + `"},
		{"tag":"two","address":"192.0.2.2","port":51820,"public_key":"` + uiNodeTestKey(3) + `"}]}`
}

func TestUINodeParameterizedGroups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	encoded, _ := json.Marshal(path)
	config := `{"endpoints":[` + uiNodeTestPeerEndpoint() + `],"outbounds":[
		{"type":"selector","tag":"proxy","outbounds":[{"tag":"wg","peer":"one"},{"tag":"wg","peer":"two"}],"default":{"tag":"wg","peer":"two"}},
		{"type":"urltest","tag":"auto","outbounds":[{"tag":"wg","peer":"two"}]}],
		"experimental":{"cache_file":{"path":` + string(encoded) + `}}}`
	groups := uiGroupTestRead(t, config)
	want := []OutboundGroupItem{{Tag: "wg", Type: "wireguard"}, {Tag: "wg[peer=two]", Type: "wireguard"}}
	if len(groups) != 2 || !reflect.DeepEqual(groups[0].Items, want) || groups[0].Selected != want[1].Tag ||
		!reflect.DeepEqual(groups[1].Items, want[1:]) || groups[1].Selected != "" {
		t.Fatalf("wrong stopped groups: %+v", groups)
	}
	if err := SelectUIConfigGroup(config, "proxy", "wg[peer=one]"); err == nil {
		t.Fatal("accepted a synthetic tag for the first peer")
	}
	if err := SelectUIConfigGroup(config, "auto", want[1].Tag); err == nil {
		t.Fatal("accepted a URL-test selection")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("reading or rejecting a selection created the cache: %v", err)
	}
	for _, item := range want {
		if err := SelectUIConfigGroup(config, "proxy", item.Tag); err != nil {
			t.Fatal(err)
		}
		if got := uiGroupTestRead(t, config)[0].Selected; got != item.Tag || uiGroupTestSnapshot(t, path)["selected/proxy"] != item.Tag {
			t.Fatalf("selector cache did not preserve %s: %s", item.Tag, got)
		}
	}
	if _, err := GetUIConfigGroups(strings.Replace(config, `"peer":"one"`, `"peer":"absent"`, 1)); err == nil {
		t.Fatal("unknown peer silently resolved to its base endpoint")
	}
}

func TestUINodeParameterizedSubscription(t *testing.T) {
	const group = `{"type":"selector","tag":"proxy","outbounds":[{"tag":"wg","peer":"one"},{"tag":"wg","peer":"two"}],"default":{"tag":"wg","peer":"two"}}`
	source := `{"endpoints":[` + uiNodeTestPeerEndpoint() + `]}`
	current := `{"outbounds":[` + group + `],"endpoints":[` + uiNodeTestPeerEndpoint() + `]}`
	update := uiSubscriptionTestApply(t, current, source, `["wg"]`, false)
	if !uiNodeEqual(uiNodeTestJSON(t, update.Config), uiNodeTestJSON(t, current)) {
		t.Fatalf("refresh changed selected peers or appended an alias: %s", update.Config)
	}
	if err := CheckConfig(update.Config); err != nil {
		t.Fatal(err)
	}
	const hop = `{"type":"socks","tag":"hop","server":"192.0.2.3","server_port":1080,"detour":{"tag":"wg","peer":"two"}}`
	imported, err := AddUIConfigNodes(`{"outbounds":[{"type":"direct","tag":"wg"}]}`, `[`+hop+`,`+uiNodeTestPeerEndpoint()+`]`, false)
	if err != nil {
		t.Fatal(err)
	}
	root := uiNodeTestObject(t, imported.Config)
	detour := uiNodeTestFind(root.list("outbounds"), "hop").object("detour")
	if detour.text("tag") != "wg 2" || detour.text("peer") != "two" {
		t.Fatalf("collision changed peer or bound to existing outbound: %s", imported.Config)
	}
	if err := CheckConfig(imported.Config); err != nil {
		t.Fatal(err)
	}
}
