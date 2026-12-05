package libbox

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestUIModuleCaseAliasesCannotBypassSandbox(t *testing.T) {
	for _, contribution := range []string{
		`"route":{"rule_set":[{"Type":"local","tag":"s","path":"secret.json"}]}`,
		`"route":{"rule_set":[{"type":"remote","tag":"s","url":"https://example.test/s","Initial_Path":"secret.json"}]}`,
		`"http_rewrite":{"map_local":[{"pattern":".","Data_Type":"file","data":"secret.json"}]}`,
		`"http_rewrite":{"resources":{"payload":{"Data_Type":"file","data":"secret.json"}}}`,
		`"scripts":{"generic":[{"name":"x","Script_Path":"secret.js"}]}`,
		`"scripts":{"generic":[{"name":"x","source":"$done();","Disabled":true}]}`,
		`"scripts":{"generic":[{"name":"x","Name":"alias","source":"$done();"}]}`,
		`"scripts":{"generic":[{"name":"x","ſource":"$done();"}]}`,
	} {
		source := option.ModuleOptions{ID: "sandbox", Enabled: true, Content: `{"format":"b-box-module","version":1,` + contribution + `}`}
		if parsed := readModule(source); parsed.Error == "" || len(parsed.values) != 0 {
			t.Fatalf("case alias escaped module policy: %s %+v", contribution, parsed)
		}
	}
	bad := option.ModuleOptions{ID: "invalid", Enabled: true, Content: `{}`}
	for _, section := range []string{"experimental", "Experimental", "EXPERIMENTAL"} {
		for _, key := range []string{"modules", "Modules", "MODULES"} {
			profile := nativeModuleTestJSON(t, moduleObject{section: moduleObject{key: []option.ModuleOptions{bad}}})
			if _, err := effectiveModuleConfig(baseContext(nil), profile); err == nil {
				t.Fatalf("case-insensitive module list skipped expansion: %s.%s", section, key)
			}
		}
	}
}

func TestUIModuleLiteralAttachmentsAndCredentialRejection(t *testing.T) {
	for _, name := range []string{"a#b.js", "a?b.js", "a%b.js", "a:b.js"} {
		source := nativeModuleTestSource(t, "literal", moduleObject{"scripts": moduleObject{"generic": []any{moduleObject{"name": "x", "script_path": name}}}})
		source.Attachments = map[string]string{name: base64.StdEncoding.EncodeToString([]byte("$done();"))}
		if parsed := readModule(source); parsed.Error != "" || parsed.values["scripts.generic"][0].(moduleObject)["source"] != "$done();" {
			t.Fatalf("literal attachment rejected: %s %+v", name, parsed)
		}
	}
	source := nativeModuleTestSource(t, "credentials", moduleObject{"mitm": moduleObject{"hosts": []string{"example.test"}}})
	source.URL = "https://user:secret@example.test/module.bbmd"
	if parsed := readModule(source); parsed.Error == "" {
		t.Fatal("credential URL accepted without resource reference")
	}
	task := NewUIHTTPTask()
	defer task.Close()
	if _, err := task.ModuleGet(source.URL, "test"); err == nil || !strings.Contains(err.Error(), "without credentials") {
		t.Fatalf("module downloader accepted URL credentials: %v", err)
	}
}

func TestUIModuleRoutePreludeHostPriorityAndStorageIsolation(t *testing.T) {
	first := nativeModuleTestSource(t, "first", moduleObject{
		"route": moduleObject{"rules": []any{moduleObject{"domain": "module.test", "action": "reject"}}},
		"mitm":  moduleObject{"hosts": []string{"module.test"}},
		"scripts": moduleObject{"generic": []any{
			moduleObject{"name": "default-a", "source": "$done();"},
			moduleObject{"name": "default-b", "source": "$done();"},
			moduleObject{"name": "explicit", "source": "$done();", "storage_namespace": "shared"},
		}},
	})
	second := first
	second.ID = "second"
	profile := nativeModuleTestJSON(t, moduleObject{
		"route": moduleObject{"rules": []any{
			moduleObject{"action": "sniff"}, moduleObject{"protocol": "dns", "action": "hijack-dns"}, moduleObject{"domain": "base.test", "action": "reject"},
		}},
		"experimental": moduleObject{"modules": []option.ModuleOptions{first, second}, "mitm": moduleObject{"hosts": []string{"-module.test"}}},
	})
	if err := CheckConfig(profile); err != nil {
		t.Fatal("module routing prelude failed actual core validation", err)
	}
	expanded, err := effectiveModuleConfig(baseContext(nil), profile)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeModuleJSON([]byte(expanded))
	if err != nil {
		t.Fatal(err)
	}
	root := decoded.(moduleObject)
	rules := root["route"].(moduleObject)["rules"].([]any)
	if len(rules) != 5 || rules[0].(moduleObject)["action"] != "sniff" || rules[1].(moduleObject)["action"] != "hijack-dns" {
		t.Fatal("module routing bypassed sniff/DNS prelude", expanded)
	}
	if rules[2].(moduleObject)["domain"] != "module.test" || rules[3].(moduleObject)["domain"] != "module.test" || rules[4].(moduleObject)["domain"] != "base.test" {
		t.Fatal("module routing did not precede the remaining profile rules", expanded)
	}
	experimental := root["experimental"].(moduleObject)
	hosts := experimental["mitm"].(moduleObject)["hosts"].([]any)
	if hosts[0] != "module.test" || hosts[len(hosts)-1] != "-module.test" {
		t.Fatal("base exclusion shadowed module host", expanded)
	}
	generic := experimental["scripts"].(moduleObject)["generic"].([]any)
	namespace := func(i int) string { return generic[i].(moduleObject)["storage_namespace"].(string) }
	if namespace(0) == "" || namespace(0) != namespace(1) || namespace(0) == namespace(2) || namespace(0) == namespace(3) || namespace(2) == namespace(5) {
		t.Fatal("module storage namespace escaped isolation", expanded)
	}
}
