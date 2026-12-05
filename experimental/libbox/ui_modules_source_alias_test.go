package libbox

import (
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestUIModuleSourceCaseAliasesCannotBypassExclusiveSources(t *testing.T) {
	for _, sourceKey := range []string{"source", "Source", "SOURCE", "sOuRcE"} {
		for _, pathKey := range []string{"script_path", "Script_Path"} {
			t.Run(sourceKey+"/"+pathKey, func(t *testing.T) {
				// A valid attachment ensures rejection comes from the conflicting
				// source fields/casing, not from a missing external resource.
				source := option.ModuleOptions{ID: "exclusive", Enabled: true,
					Content:     fmt.Sprintf(`{"format":"b-box-module","version":1,"scripts":{"generic":[{"name":"x",%q:"$done({inline:true});",%q:"helper.js"}]}}`, sourceKey, pathKey),
					Attachments: map[string]string{"helper.js": base64.StdEncoding.EncodeToString([]byte("$done({attachment:true});"))}}
				if parsed := readModule(source); parsed.Error == "" || len(parsed.values) != 0 {
					t.Fatalf("exclusive source policy bypassed by %s + %s: %+v", sourceKey, pathKey, parsed)
				}
			})
		}
	}
}
