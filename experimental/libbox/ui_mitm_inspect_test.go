package libbox

import (
	"encoding/json"
	"testing"
)

func TestUIMITMTargetUsesEffectiveOrderedRulesAndExplicitScope(t *testing.T) {
	payload := `{"format":"b-box-module","version":1,"mitm":{"hosts":["module.test"]}}`
	module, _ := json.Marshal(payload)
	config := `{"experimental":{"mitm":{"enabled":true,"hosts":["-blocked.test","*.test"],"ports":[443],"packages":["allowed.app"]},"modules":[{"id":"m","enabled":true,"content":` + string(module) + `}]}}`
	for _, tc := range []struct {
		url, packages string
		matched       bool
	}{
		{"https://module.test/", "", true},
		{"https://blocked.test/", "", false},
		{"https://a.test/", "", true},
		{"https://a.test:8443/", "", false},
		{"https://a.test/", `["allowed.app"]`, true},
		{"https://a.test/", `["other.app"]`, false},
		{"https://a.test/", `[]`, false},
	} {
		t.Run(tc.url+tc.packages, func(t *testing.T) {
			value, err := CheckUIMITMTarget(config, tc.url, tc.packages)
			if err != nil {
				t.Fatal(err)
			}
			var result struct {
				Enabled, Matched, PackageRestricted bool
				Packages                            []string
			}
			if err := json.Unmarshal([]byte(value), &result); err != nil {
				t.Fatal(err)
			}
			if !result.Enabled || result.Matched != tc.matched || !result.PackageRestricted || len(result.Packages) != 1 || result.Packages[0] != "allowed.app" {
				t.Fatal(value)
			}
		})
	}
	for _, input := range []string{"", "http://a.test/", "https://user:pass@a.test/", "https://a.test:0/", "https://a.test:99999/"} {
		if value, err := CheckUIMITMTarget(config, input, ""); err == nil {
			t.Fatalf("accepted %s: %s", input, value)
		}
	}
	for _, packages := range []string{`null`, `[42]`, `{}`} {
		if _, err := CheckUIMITMTarget(config, "https://a.test/", packages); err == nil {
			t.Fatalf("accepted packages %s", packages)
		}
	}
	if value, err := CheckUIMITMTarget(`{}`, "https://a.test/", ""); err != nil || value != `{"enabled":false,"matched":false,"packageRestricted":false,"packages":[]}` {
		t.Fatalf("%s: %v", value, err)
	}
}
