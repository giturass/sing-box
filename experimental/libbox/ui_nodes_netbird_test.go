//go:build with_netbird

package libbox

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

// Exercise the NetBird endpoint and DNS constructors without starting a service.
func TestUINodeNetBirdSelection(t *testing.T) {
	path, err := json.Marshal(filepath.Join(t.TempDir(), "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	config := `{
		"dns":{"servers":[{"type":"local","tag":"local"},{"type":"netbird","tag":"nb-dns","endpoint":"nb"}]},
		"endpoints":[{"type":"netbird","tag":"nb","domain_resolver":"local"}],
		"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","outbounds":["direct","nb"]}],
		"experimental":{"cache_file":{"path":` + string(path) + `}}
	}`
	if _, err := ShareUIConfigNodes(config, `["nb"]`); err == nil {
		t.Fatal("NetBird endpoint was exposed as a shareable proxy node")
	}
	if err := SelectUIConfigGroup(config, "proxy", "nb"); err != nil {
		t.Fatal(err)
	}
	groups := uiGroupTestRead(t, config)
	if len(groups) != 1 || len(groups[0].Items) != 2 || groups[0].Selected != "nb" ||
		groups[0].Items[1].Tag != "nb" || groups[0].Items[1].Type != "netbird" {
		t.Fatalf("unexpected NetBird selection: %+v", groups)
	}
}
