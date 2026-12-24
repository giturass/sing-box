//go:build with_tailscale

package libbox

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestUINodeTailscaleExitSelection(t *testing.T) {
	path, err := json.Marshal(filepath.Join(t.TempDir(), "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	config := `{"endpoints":[{"type":"tailscale","tag":"ts","hostname":"test-client"}],
		"outbounds":[{"type":"selector","tag":"proxy","outbounds":["ts",{"tag":"ts","exit_node":"edge"}],
			"default":{"tag":"ts","exit_node":"edge"}}],
		"experimental":{"cache_file":{"path":` + string(path) + `}}}`
	const exit = "ts[exit_node=edge]"
	groups := uiGroupTestRead(t, config)
	if len(groups) != 1 || len(groups[0].Items) != 2 || groups[0].Items[0].Tag != "ts" ||
		groups[0].Items[1].Tag != exit || groups[0].Items[1].Type != "tailscale" || groups[0].Selected != exit {
		t.Fatalf("unexpected exit node reference: %+v", groups)
	}
	for _, tag := range []string{"ts", exit} {
		if err := SelectUIConfigGroup(config, "proxy", tag); err != nil {
			t.Fatal(err)
		}
		if selected := uiGroupTestRead(t, config)[0].Selected; selected != tag {
			t.Fatalf("cached selection = %q, want %q", selected, tag)
		}
	}
}
