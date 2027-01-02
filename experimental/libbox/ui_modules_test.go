package libbox

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
)

func moduleTestJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func testSurgeModule(id, content string) option.ModuleOptions {
	return option.ModuleOptions{ID: id, Enabled: true, Content: content}
}

func testScriptModule(id, content string) option.ModuleOptions {
	source := testSurgeModule(id, content)
	source.Attachments = map[string]string{"helper.js": base64.StdEncoding.EncodeToString([]byte("$done();"))}
	return source
}

func moduleTestProfile(t *testing.T, modules ...option.ModuleOptions) string {
	t.Helper()
	return moduleTestJSON(t, moduleObject{"experimental": moduleObject{"modules": modules}})
}

// Exercise full profile validation as well as the effective options consumed
// at service startup. Neither step should download resources or run scripts.
func checkedModuleOptions(t *testing.T, profile string) option.Options {
	t.Helper()
	if err := CheckConfig(profile); err != nil {
		t.Fatal(err)
	}
	ctx := baseContext(nil)
	expanded, err := effectiveModuleConfig(ctx, profile)
	if err != nil {
		t.Fatal(err)
	}
	options, err := parseConfig(ctx, expanded)
	if err != nil {
		t.Fatal(err)
	}
	again, err := effectiveModuleConfig(ctx, expanded)
	if err != nil || expanded != again {
		t.Fatal("expansion was not idempotent", err)
	}
	return options
}

func TestUISurgeModuleLifecycle(t *testing.T) {
	text := `#!name=测试模块
#!desc=Line one\nLine two
# a comment
[rUlE]
DOMAIN,{{{host}}},"{{{policy}}}" // use a named outbound
; another comment
[MITM]
hostname = %APPEND% {{{host}}}
[URL Rewrite]
^https://old\.test/ _ reject
[Script]
helper = type=generic,script-path=helper.js
#!arguments=host:default.test, policy:"local, one"`
	module := testScriptModule("surge", "\ufeff"+strings.ReplaceAll(text, "\n", "\r\n"))
	module.Arguments = map[string]string{"host": "override.test"}
	description, err := DescribeModule(moduleTestJSON(t, module))
	var parsed moduleDescription
	if err != nil || json.Unmarshal([]byte(description), &parsed) != nil || !parsed.Supported || parsed.Error != "" || !parsed.HasScripts {
		t.Fatal(description, err)
	}
	if parsed.Name != "测试模块" || parsed.Description != "Line one\nLine two" || parsed.Defaults["host"] != "default.test" || parsed.Arguments["host"] != "override.test" || parsed.Arguments["policy"] != "local, one" {
		t.Fatal(description)
	}
	if len(parsed.Lines["rule"]) != 1 || !strings.Contains(parsed.Lines["rule"][0].Text, "override.test") || len(parsed.Lines["mitm"]) != 1 || parsed.Lines["mitm"][0].Text != "override.test" {
		t.Fatal(description)
	}
	profile := moduleTestJSON(t, moduleObject{
		"outbounds": []any{moduleObject{"type": "direct", "tag": "local, one"}},
		"route": moduleObject{"rules": []any{
			moduleObject{"action": "sniff"},
			moduleObject{"protocol": "dns", "action": "hijack-dns"},
			moduleObject{"domain": "base.test", "action": "reject"},
		}},
		"experimental": moduleObject{
			"modules":      []option.ModuleOptions{module},
			"mitm":         moduleObject{"hosts": []string{"base.test"}},
			"scripts":      moduleObject{"generic": []any{moduleObject{"name": "base", "source": "$done();"}}},
			"http_rewrite": moduleObject{"max_body_bytes": int64(9007199254740993)},
		},
	})
	formatted, err := FormatConfig(profile)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := parseConfig(baseContext(nil), formatted)
	if err != nil || len(stored.Route.Rules) != 3 || len(stored.Experimental.Modules) != 1 || stored.Experimental.Modules[0].Content != module.Content || stored.Experimental.Modules[0].Arguments["host"] != "override.test" {
		t.Fatal(formatted, err)
	}
	options := checkedModuleOptions(t, formatted)
	rules := options.Route.Rules
	if len(rules) != 4 || rules[0].DefaultOptions.Action != "sniff" || rules[1].DefaultOptions.Action != "hijack-dns" || rules[2].DefaultOptions.RouteOptions.Outbound.Tag != "local, one" || !slices.Equal(rules[2].DefaultOptions.Domain, []string{"override.test"}) || !slices.Equal(rules[3].DefaultOptions.Domain, []string{"base.test"}) {
		t.Fatal(rules)
	}
	exp := options.Experimental
	if len(exp.Modules) != 0 || exp.Scripts.Enabled || exp.HTTPRewrite.Enabled || exp.MITM.Enabled || exp.HTTPRewrite.MaxBodyBytes != 9007199254740993 {
		t.Fatal(exp)
	}
	if !slices.Equal(exp.MITM.Hosts, []string{"base.test", "override.test"}) || len(exp.Scripts.Generic) != 2 || exp.Scripts.Generic[0].Name != "base" {
		t.Fatal(exp)
	}
	if needs, err := NeedsUIMITMCA(formatted); err != nil || needs {
		t.Fatal("disabled MITM requested a certificate", err)
	}
}

func TestUISurgeModuleMITMOrderAndActivation(t *testing.T) {
	first := testSurgeModule("first", "[MITM]\nhostname = %APPEND% one.test,*.first.test:8443")
	second := testSurgeModule("second", "[MITM]\nhostname = %INSERT% -skip.first.test\nhostname = %append% two.test")
	replace := testSurgeModule("replace", "[MITM]\nhostname = NEW.test\nhostname = %INSERT% -private.test")
	profile := func(modules ...option.ModuleOptions) string {
		return moduleTestJSON(t, moduleObject{"experimental": moduleObject{
			"modules": modules, "mitm": moduleObject{"enabled": true, "h2": false, "hosts": []string{"base.test"}},
		}})
	}
	mitm := checkedModuleOptions(t, profile(first, second)).Experimental.MITM
	if !mitm.Enabled || mitm.H2 || !slices.Equal(mitm.Hosts, []string{"-skip.first.test", "base.test", "one.test", "*.first.test:8443", "two.test"}) {
		t.Fatal(mitm)
	}
	if hosts := checkedModuleOptions(t, profile(first, second, replace)).Experimental.MITM.Hosts; !slices.Equal(hosts, []string{"-private.test", "new.test"}) {
		t.Fatal(hosts)
	}
	for _, enabled := range []bool{true, false} {
		first.Enabled = enabled
		content := moduleTestJSON(t, moduleObject{"experimental": moduleObject{
			"modules": []option.ModuleOptions{first}, "mitm": moduleObject{"enabled": true},
		}})
		if needs, err := NeedsUIMITMCA(content); err != nil || needs != enabled {
			t.Fatal("CA requirement disagrees with effective hosts", needs, err)
		}
	}
}

func TestUISurgeModuleRoutingAndPolicyPreflight(t *testing.T) {
	module := testSurgeModule("route", `[Rule]
DOMAIN-SUFFIX,Example.TEST,DIRECT
AND,((NETWORK,TCP),(DEST-PORT,8000-8010),(NOT,((DOMAIN,skip.test)))),REJECT-DROP
IP-CIDR,192.0.2.0/24,REJECT,no-resolve
IP-CIDR6,2001:db8::/32,DIRECT
PROTOCOL,HTTP,REJECT-NO-DROP`)
	profile := moduleTestProfile(t, module)
	options := checkedModuleOptions(t, profile)
	if len(options.Outbounds) != 1 || options.Outbounds[0].Type != "direct" || options.Outbounds[0].Tag != "DIRECT" {
		t.Fatal(options.Outbounds)
	}
	rules := options.Route.Rules
	if len(rules) != 7 || !slices.Equal(rules[0].DefaultOptions.DomainSuffix, []string{"example.test"}) || rules[0].DefaultOptions.RouteOptions.Outbound.Tag != "DIRECT" || len(rules[2].DefaultOptions.IPCIDR) != 1 || !rules[3].DefaultOptions.ResolveOptions.RouteOnly || rules[5].DefaultOptions.Action != "sniff" || !rules[6].DefaultOptions.RejectOptions.NoDrop {
		t.Fatal(rules)
	}
	logical := rules[1].LogicalOptions
	if logical.Mode != "and" || logical.RejectOptions.Method != "drop" || len(logical.Rules) != 3 || !slices.Equal(logical.Rules[1].DefaultOptions.PortRange, []string{"8000:8010"}) || !logical.Rules[2].LogicalOptions.Invert {
		t.Fatal(logical)
	}
	if lines := readModule(module).Lines["rule"]; len(lines) != 5 {
		t.Fatalf("preparatory actions leaked into the rule list: %+v", lines)
	}
	withOutbound := func(outbound moduleObject) string {
		return moduleTestJSON(t, moduleObject{
			"outbounds":    []any{moduleObject{"type": "direct", "tag": "base"}, outbound},
			"experimental": moduleObject{"modules": []option.ModuleOptions{module}},
		})
	}
	if opts := checkedModuleOptions(t, withOutbound(moduleObject{"type": "direct", "tag": "DIRECT"})); len(opts.Outbounds) != 2 {
		t.Fatal("DIRECT duplicated", opts.Outbounds)
	}
	conflict := withOutbound(moduleObject{"type": "selector", "tag": "DIRECT", "outbounds": []string{"base"}})
	if _, err := effectiveModuleConfig(baseContext(nil), conflict); err == nil {
		t.Fatal("DIRECT policy used a non-direct outbound")
	}
	module.Content = "[Rule]\nDOMAIN,sample.test,missing"
	if preview := readModule(module); preview.Error != "" {
		t.Fatal("preview needs a profile to check named policies", preview)
	}
	if err := CheckConfig(moduleTestProfile(t, module)); err == nil {
		t.Fatal("unknown named policy admitted at preflight")
	}
	module.Enabled = false
	if err := CheckConfig(moduleTestProfile(t, module)); err != nil {
		t.Fatal(err)
	}
}

func TestUISurgeModuleRuleSetResolution(t *testing.T) {
	source := testSurgeModule("sets", `[Rule]
RULE-SET,Choice,REJECT
RULE-SET,attached.list,REJECT
DOMAIN-SET,domains.list,REJECT
RULE-SET,Choice,DIRECT
[Ruleset Choice]
DOMAIN,one.test
DOMAIN,two.test`)
	source.Attachments = map[string]string{
		"attached.list": base64.StdEncoding.EncodeToString([]byte("\ufeff# comment\r\nDOMAIN-SUFFIX,attached.test\r\n")),
		"domains.list":  base64.StdEncoding.EncodeToString([]byte(".suffix.test\nexact.test\n")),
	}
	profile := moduleTestJSON(t, moduleObject{
		"route":        moduleObject{"rule_set": []any{moduleObject{"tag": "base", "rules": []any{moduleObject{"domain": "base.test"}}}}},
		"experimental": moduleObject{"modules": []option.ModuleOptions{source}},
	})
	route := checkedModuleOptions(t, profile).Route
	sets := route.RuleSet
	if len(sets) != 4 || sets[0].Tag[0] != "base" || len(route.Rules) != 4 {
		t.Fatal(route)
	}
	for index, set := range []int{1, 2, 3, 1} {
		if !slices.Equal(route.Rules[index].DefaultOptions.RuleSet, sets[set].Tag) {
			t.Fatalf("rule %d did not reuse the correct generated tag: %+v", index, route)
		}
	}
	if rules := sets[1].InlineOptions.Rules; len(rules) != 1 || !slices.Equal(rules[0].DefaultOptions.Domain, []string{"one.test", "two.test"}) {
		t.Fatal(rules)
	}
	if rules := sets[2].InlineOptions.Rules; len(rules) != 1 || !slices.Equal(rules[0].DefaultOptions.DomainSuffix, []string{"attached.test"}) {
		t.Fatal(rules)
	}
	if rules := sets[3].InlineOptions.Rules; len(rules) != 2 || !slices.Equal(rules[0].DefaultOptions.DomainSuffix, []string{"suffix.test"}) || !slices.Equal(rules[1].DefaultOptions.Domain, []string{"exact.test"}) {
		t.Fatal(rules)
	}
	for _, bad := range []string{"RULE-SET,nested.list", "DOMAIN,one.test,REJECT", "DOMAIN,one.test\nBAD,match"} {
		source.Attachments["attached.list"] = base64.StdEncoding.EncodeToString([]byte(bad))
		if parsed := readModule(source); parsed.Error == "" || len(parsed.Lines) != 0 {
			t.Fatal("invalid rule set was partially applied", bad, parsed)
		}
	}
}

func TestUISurgeModuleSharedRuleSets(t *testing.T) {
	use := testSurgeModule("use", "[Rule]\nRULE-SET,Shared,REJECT\nRULE-SET,Ads.v2,DIRECT")
	first := testSurgeModule("first", "[Ruleset Shared]\nDOMAIN,first.test\n[Ruleset Ads.v2]\nDOMAIN,ads.test")
	last := testSurgeModule("last", "[Ruleset Shared]\nDOMAIN,last.test\nIP-CIDR,192.0.2.0/24")
	if preview := readModule(use); preview.Error != "" || len(preview.Lines["rule"]) != 2 {
		t.Fatal(preview)
	}
	for _, modules := range [][]option.ModuleOptions{{use, first, last}, {first, use, last}} {
		route := checkedModuleOptions(t, moduleTestProfile(t, modules...)).Route
		if len(route.RuleSet) != 2 || len(route.Rules) != 3 || !route.Rules[0].DefaultOptions.ResolveOptions.RouteOnly ||
			!slices.Equal(route.Rules[1].DefaultOptions.RuleSet, []string{"Shared"}) ||
			!slices.Equal(route.Rules[2].DefaultOptions.RuleSet, []string{"Ads.v2"}) {
			t.Fatal(route)
		}
		rules := route.RuleSet[0].InlineOptions.Rules
		if len(rules) != 3 || !slices.Equal(rules[0].DefaultOptions.Domain, []string{"first.test"}) ||
			!slices.Equal(rules[1].DefaultOptions.Domain, []string{"last.test"}) || len(rules[2].DefaultOptions.IPCIDR) != 1 {
			t.Fatal(rules)
		}
	}
	last.Enabled = false
	route := checkedModuleOptions(t, moduleTestProfile(t, use, first, last)).Route
	if len(route.Rules) != 2 || len(route.RuleSet[0].InlineOptions.Rules) != 1 {
		t.Fatal("disabled module left rules or a resolve action", route)
	}
	first.Enabled = false
	for _, url := range []string{"", "https://example.test/module.sgmodule"} {
		use.URL = url
		if err := CheckConfig(moduleTestProfile(t, use, first, last)); err == nil {
			t.Fatal("accepted a missing shared set", use.URL)
		}
	}
	for _, name := range []string{"Ads.v2", "absent.list"} {
		missing := testSurgeModule("missing", "[Rule]\nRULE-SET,"+name+",REJECT")
		if err := CheckConfig(moduleTestProfile(t, missing)); err == nil {
			t.Fatal("accepted a missing local set", name)
		}
	}
}

func TestUISurgeModuleExtendsProfileRuleSet(t *testing.T) {
	extend := testSurgeModule("extend", "[Ruleset Choices]\nDOMAIN,added.test")
	use := testSurgeModule("use", "[Rule]\nRULE-SET,Choices,REJECT")
	profile := moduleTestJSON(t, moduleObject{
		"route": moduleObject{"rule_set": []any{moduleObject{"tag": "Choices", "rules": []any{
			moduleObject{"ip_cidr": "192.0.2.0/24"},
		}}}},
		"experimental": moduleObject{"modules": []option.ModuleOptions{use, extend}},
	})
	route := checkedModuleOptions(t, profile).Route
	if len(route.RuleSet) != 1 || len(route.Rules) != 2 || !route.Rules[0].DefaultOptions.ResolveOptions.RouteOnly {
		t.Fatal(route)
	}
	rules := route.RuleSet[0].InlineOptions.Rules
	if len(rules) != 2 || len(rules[0].DefaultOptions.IPCIDR) != 1 || !slices.Equal(rules[1].DefaultOptions.Domain, []string{"added.test"}) {
		t.Fatal(rules)
	}
	for _, text := range []string{
		"[Rule]\nRULE-SET,Choices,REJECT\n[Ruleset Choices]\nDOMAIN,added.test",
		"[Ruleset Choices]\nDOMAIN,added.test\n[Rule]\nRULE-SET,Choices,REJECT",
	} {
		preview := readModule(testSurgeModule("preview", text))
		if lines := preview.Lines["rule sets"]; len(lines) != 1 || lines[0].Text != "DOMAIN,added.test" {
			t.Fatal(preview)
		}
	}
	shadow := testSurgeModule("shadow", "[Ruleset SYSTEM]\nDOMAIN,shadow.test\n[Rule]\nRULE-SET,SYSTEM,DIRECT")
	if err := CheckConfig(moduleTestProfile(t, shadow)); err == nil {
		t.Fatal("inline set shadowed SYSTEM")
	}
}

func TestUISurgeModuleRemoteRuleSets(t *testing.T) {
	source := testSurgeModule("remote", `[Rule]
RULE-SET,../lists/rules.list,REJECT,update-interval=7200
DOMAIN-SET,domains.list,REJECT
RULE-SET,../lists/rules.list,DIRECT,update-interval=7200`)
	source.URL = "https://example.test/modules/example.sgmodule"
	route := checkedModuleOptions(t, moduleTestProfile(t, source)).Route
	if len(route.RuleSet) != 2 || len(route.Rules) != 4 || !route.Rules[0].DefaultOptions.ResolveOptions.RouteOnly {
		t.Fatal(route)
	}
	rules, domains := route.RuleSet[0], route.RuleSet[1]
	if rules.Type != "remote" || rules.Format != "surge" || rules.RemoteOptions.URL != "https://example.test/lists/rules.list" || time.Duration(rules.RemoteOptions.UpdateInterval) != 2*time.Hour {
		t.Fatal(rules)
	}
	if domains.Type != "remote" || domains.Format != "surge-domain" || domains.RemoteOptions.URL != "https://example.test/modules/domains.list" {
		t.Fatal(domains)
	}
	source.Content += "\nRULE-SET,../lists/rules.list,REJECT,update-interval=3600"
	if parsed := readModule(source); parsed.Error == "" || len(parsed.Lines) != 0 {
		t.Fatal("conflicting update intervals were accepted", parsed)
	}
}

func TestUISurgeModuleHostRecordsAndServers(t *testing.T) {
	source := testSurgeModule("hosts", `[Host]
*.example.test = 192.0.2.1, 2001:db8::1
first.test = server:8.8.8.8
second.test = server:8.8.8.8
system.test = server:system`)
	profile := moduleTestJSON(t, moduleObject{
		"dns": moduleObject{
			"servers": []any{moduleObject{"type": "local", "tag": "base"}},
			"rules":   []any{moduleObject{"domain": "base.test", "server": "base"}},
		},
		"experimental": moduleObject{"modules": []option.ModuleOptions{source}},
	})
	dns := checkedModuleOptions(t, profile).DNS
	if len(dns.Servers) != 3 || dns.Servers[0].Tag != "base" || len(dns.Rules) != 6 || dns.Rules[5].DefaultOptions.RouteOptions.Server != "base" {
		t.Fatal(dns)
	}
	for _, rule := range dns.Rules[:2] {
		opts := rule.DefaultOptions
		if opts.Action != "predefined" || len(opts.PredefinedOptions.Answer) != 1 || len(opts.QueryType) != 1 {
			t.Fatal(opts)
		}
	}
	if dns.Rules[0].DefaultOptions.QueryType[0] == dns.Rules[1].DefaultOptions.QueryType[0] {
		t.Fatal("duplicate DNS record family", dns.Rules)
	}
	if dns.Rules[2].DefaultOptions.RouteOptions.Server != dns.Servers[1].Tag || dns.Rules[3].DefaultOptions.RouteOptions.Server != dns.Servers[1].Tag || dns.Rules[4].DefaultOptions.RouteOptions.Server != dns.Servers[2].Tag {
		t.Fatal(dns)
	}
	// Module-specific DNS servers must never become the implicit default.
	source.Content = "[Host]\nfirst.test = server:8.8.8.8"
	dns = checkedModuleOptions(t, moduleTestProfile(t, source)).DNS
	if len(dns.Servers) != 2 || dns.Servers[0].Type != "local" || dns.Servers[1].Tag != dns.Rules[0].DefaultOptions.RouteOptions.Server {
		t.Fatal(dns)
	}
}

func TestUISurgeModuleHostResolverBootstrap(t *testing.T) {
	source := testSurgeModule("doh", `[Host]
first.test = server:https://dns.example.test/dns-query
second.test = server:https://192.0.2.1/dns-query`)
	for _, test := range []struct {
		name string
		base moduleObject
		want string
	}{
		{"implicit local", moduleObject{}, "0"},
		{"first server", moduleObject{"dns": moduleObject{"servers": []any{
			moduleObject{"type": "local", "tag": "base"},
		}}}, "base"},
		{"explicit final", moduleObject{"dns": moduleObject{"final": "other", "servers": []any{
			moduleObject{"type": "local", "tag": "base"},
			moduleObject{"type": "local", "tag": "other"},
		}}}, "other"},
		{"route resolver", moduleObject{
			"dns": moduleObject{"final": "base", "servers": []any{
				moduleObject{"type": "local", "tag": "base"},
				moduleObject{"type": "local", "tag": "bootstrap"},
			}},
			"route": moduleObject{"default_domain_resolver": moduleObject{"server": "bootstrap", "disable_cache": true}},
		}, "bootstrap"},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.base["experimental"] = moduleObject{"modules": []option.ModuleOptions{source}}
			servers := checkedModuleOptions(t, moduleTestJSON(t, test.base)).DNS.Servers
			n := len(servers)
			byName := servers[n-2].Options.(*option.RemoteHTTPSDNSServerOptions)
			byIP := servers[n-1].Options.(*option.RemoteHTTPSDNSServerOptions)
			resolver := byName.DomainResolver
			if resolver == nil || resolver.Server != test.want || resolver.DisableCache != (test.base["route"] != nil) {
				t.Fatal("unexpected bootstrap resolver", resolver)
			}
			if byIP.DomainResolver != nil {
				t.Fatal("IP address should not require a resolver", byIP.DomainResolver)
			}
		})
	}
}

func TestUISurgeModuleRewriteLines(t *testing.T) {
	source := testSurgeModule("rewrite", `[URL Rewrite]
^https://old\.test/(.*) https://new.test/$1 302
^https://blocked\.test/ reject
[Header Rewrite]
http-request ^https://new\.test/ header-add DNT 1
[Body Rewrite]
http-response ^https://new\.test/ old new one two
http-response-jq ^https://new\.test/ '.name = "Hello world"'
[Map Remote]
^https://from\.test/(.*) https://to.test/$1
[Map Local]
^https://one\.test/ data-type=text data="ok now" status-code=200 header="X-Test: yes"
^https://two\.test/ data-type=tiny-gif`)
	profile := moduleTestJSON(t, moduleObject{"experimental": moduleObject{
		"modules":      []option.ModuleOptions{source},
		"http_rewrite": moduleObject{"enabled": true, "url_rewrite": []string{"^https://base.test/ _ reject"}},
	}})
	cfg := checkedModuleOptions(t, profile).Experimental.HTTPRewrite
	if len(cfg.URLRewrite) != 3 || cfg.URLRewrite[0].Action != "302" || cfg.URLRewrite[0].Replacement != "https://new.test/$1" || cfg.URLRewrite[1].Action != "reject" || cfg.URLRewrite[2].Pattern != "^https://base.test/" {
		t.Fatal(cfg.URLRewrite)
	}
	if len(cfg.HeaderRewrite) != 1 || cfg.HeaderRewrite[0].Header != "DNT" || len(cfg.BodyRewrite) != 2 || cfg.BodyRewrite[0].Regex != "old" || cfg.BodyRewrite[1].JQ == nil || *cfg.BodyRewrite[1].JQ != `.name = "Hello world"` {
		t.Fatal(cfg)
	}
	if len(cfg.MapRemote) != 1 || cfg.MapRemote[0].Replacement != "https://to.test/$1" || len(cfg.MapLocal) != 2 || cfg.MapLocal[0].Data != "ok now" || len(cfg.MapLocal[0].Headers) != 1 || cfg.MapLocal[1].DataType != "tiny-gif" {
		t.Fatal(cfg)
	}
}

func TestUISurgeModuleAttachmentsAndRelativeURLs(t *testing.T) {
	source := testScriptModule("attachments", `[Script]
http-request ^https://example\.test/ script-path=helper.js, requires-body=1, binary-body-mode=1, full-header-mode=true, timeout=1.25, max-size=4000, argument="first, second"
helper = type=generic,script-path=helper.js,script-update-interval=60
[Map Local]
^https://one\.test/ data="asset.bin" update-interval=60`)
	asset := base64.StdEncoding.EncodeToString([]byte{0, 255, 128})
	source.Attachments["asset.bin"] = asset
	exp := checkedModuleOptions(t, moduleTestProfile(t, source)).Experimental
	http := exp.Scripts.HTTP[0]
	if http.Name != "helper.js" || http.Phase != "request" || http.Pattern != `^https://example\.test/` || !http.RequiresBody || !http.BinaryBody || !http.FullHeaders || http.TimeoutMS != 1250 || http.MaxBodyBytes != 4000 || http.Argument != "first, second" {
		t.Fatal(http)
	}
	if local := exp.HTTPRewrite.MapLocal[0]; local.DataType != "base64" || local.Data != asset || exp.Scripts.Generic[0].Source != "$done();" || exp.Scripts.Generic[0].ScriptPath != "" {
		t.Fatal(exp)
	}
	source.URL, source.Attachments = "https://example.test/modules/example.sgmodule?version=1", nil
	exp = checkedModuleOptions(t, moduleTestProfile(t, source)).Experimental
	if script := exp.Scripts.Generic[0]; script.ScriptPath != "https://example.test/modules/helper.js" || script.ScriptUpdateInterval != 60 || script.Source != "" {
		t.Fatal(script)
	}
	if local := exp.HTTPRewrite.MapLocal[0]; local.DataType != "file" || local.Data != "https://example.test/modules/asset.bin" || local.UpdateInterval != 60 {
		t.Fatal(local)
	}
	source.URL = ""
	if parsed := readModule(source); parsed.Error == "" || len(parsed.values) != 0 {
		t.Fatal("local module read arbitrary profile file", parsed)
	}
	for _, name := range []string{"../helper.js", "/helper.js", "file:///helper.js", "https://user:pass@example.test/helper.js"} {
		source = testScriptModule("unsafe", "[Script]\nhelper = type=generic,script-path="+name)
		source.Attachments[name] = source.Attachments["helper.js"]
		if parsed := readModule(source); parsed.Error == "" {
			t.Fatal("unsafe script path accepted", name)
		}
	}
	for _, encoded := range []string{"!", asset, base64.StdEncoding.EncodeToString([]byte("const ="))} {
		source = testScriptModule("invalid", "[Script]\nhelper = type=generic,script-path=helper.js")
		source.Attachments["helper.js"] = encoded
		if parsed := readModule(source); parsed.Error == "" {
			t.Fatal("invalid script attachment accepted", encoded)
		}
	}
}

func TestUISurgeModuleScriptOrderingAndNamespace(t *testing.T) {
	base := moduleObject{
		"http":    []any{moduleObject{"name": "base", "pattern": "^https://example.test/", "phase": "request", "source": "$done();"}},
		"stream":  []any{moduleObject{"name": "base", "type": "websocket", "source": "$done();"}},
		"cron":    []any{moduleObject{"name": "base", "cron": "* * * * *", "source": "$done();"}},
		"event":   []any{moduleObject{"name": "base", "event": "engine-started", "source": "$done();"}},
		"generic": []any{moduleObject{"name": "base", "source": "$done();"}},
	}
	module := func(id string) option.ModuleOptions {
		source := testScriptModule(id, `#!arguments=task:example
[Script]
{{{task}}} = type=http-response,pattern=^https://example\.test/,script-path=helper.js
{{{task}}} = type=websocket,direction=client,script-path=helper.js
{{{task}}} = type=cron,cronexp="0,30 * * * *",script-path=helper.js
{{{task}}} = type=event,event-name=engine-started,script-path=helper.js
{{{task}}} = type=generic,script-path=helper.js
[Map Local]
^https://example\.test/ data=asset.bin`)
		source.Arguments = map[string]string{"task": id}
		source.Attachments["asset.bin"] = base64.StdEncoding.EncodeToString([]byte(id))
		return source
	}
	profile := moduleTestJSON(t, moduleObject{"experimental": moduleObject{
		"scripts":      base,
		"modules":      []option.ModuleOptions{module("first"), module("second")},
		"http_rewrite": moduleObject{"map_local": []any{moduleObject{"pattern": "^https://base.test/", "data": "base"}}},
	}})
	exp := checkedModuleOptions(t, profile).Experimental
	value := exp.Scripts
	for kind, names := range map[string][]string{
		"http":    {value.HTTP[0].Name, value.HTTP[1].Name, value.HTTP[2].Name},
		"stream":  {value.Stream[0].Name, value.Stream[1].Name, value.Stream[2].Name},
		"cron":    {value.Cron[0].Name, value.Cron[1].Name, value.Cron[2].Name},
		"event":   {value.Event[0].Name, value.Event[1].Name, value.Event[2].Name},
		"generic": {value.Generic[0].Name, value.Generic[1].Name, value.Generic[2].Name},
	} {
		want := []string{"base", "first", "second"}
		if kind == "http" || kind == "stream" {
			want = []string{"first", "second", "base"}
		}
		if !slices.Equal(names, want) {
			t.Fatal(kind, names)
		}
	}
	if value.Generic[0].StorageNamespace != "" || value.Generic[1].StorageNamespace == "" || value.Generic[2].StorageNamespace == "" || value.Generic[1].StorageNamespace == value.Generic[2].StorageNamespace || value.Generic[1].StorageNamespace != value.HTTP[0].StorageNamespace {
		t.Fatalf("module script storage namespaces were not isolated: %+v", value.Generic)
	}
	if local := exp.HTTPRewrite.MapLocal; len(local) != 3 || local[0].Data != "Zmlyc3Q=" || local[1].Data != "c2Vjb25k" || local[2].Data != "base" {
		t.Fatal(local)
	}
	details, err := DescribeProfileModule(profile, "second")
	var description moduleDescription
	if err != nil || json.Unmarshal([]byte(details), &description) != nil || len(description.Lines["script"]) != 5 {
		t.Fatal(details, err)
	}
	for _, line := range description.Lines["script"] {
		if line.Kind == "cron" || line.Kind == "event" || line.Kind == "generic" {
			if line.Index != 2 {
				t.Fatal(details)
			}
		}
	}
}

func TestUISurgeModulePanelsAndTaskIndices(t *testing.T) {
	module := testScriptModule("panels", `[Panel]
Static = title="Title, text",content=One\nTwo,style=info,icon=bolt,icon-color=#FF0000
Dynamic = script-name=helper,update-interval=60
Disabled = script-name=off,update-interval=60
[Script]
off = type=generic,script-path=helper.js,disabled=true
helper = type=generic,script-path=helper.js`)
	prior := testScriptModule("prior", "[Script]\nhelper = type=generic,script-path=helper.js")
	disabled := prior
	disabled.ID, disabled.Enabled = "disabled", false
	base := moduleObject{"generic": []any{moduleObject{"name": "base", "source": "$done();"}, moduleObject{"name": "base-off", "source": "$done();", "disabled": true}}}
	profile := func(target option.ModuleOptions) string {
		return moduleTestJSON(t, moduleObject{"experimental": moduleObject{"scripts": base, "modules": []option.ModuleOptions{prior, disabled, target}}})
	}
	details, err := DescribeProfileModule(profile(module), module.ID)
	var parsed moduleDescription
	if err != nil || json.Unmarshal([]byte(details), &parsed) != nil || len(parsed.Panels) != 3 || parsed.Panels[0].Index != -1 || parsed.Panels[1].Index != 4 || parsed.Panels[1].UpdateInterval != 60 {
		t.Fatal(details, err)
	}
	if static := parsed.Panels[0]; static.Title != "Title, text" || static.Content != "One\nTwo" || static.Style != "info" {
		t.Fatal(static)
	}
	if parsed.Lines["script"][0].Index != 3 || parsed.Lines["script"][1].Index != 4 || !parsed.Lines["script"][0].Disabled || parsed.Lines["script"][1].Disabled || !parsed.Panels[2].Disabled || parsed.Panels[2].Index != 3 || parsed.Panels[1].Disabled {
		t.Fatal(details)
	}
	list, err := DescribeProfileModulePanels(profile(module))
	var panels []modulePanel
	if err != nil || json.Unmarshal([]byte(list), &panels) != nil || len(panels) != 3 || panels[1].Index != 4 || panels[1].ModuleID != module.ID || panels[1].Disabled || !panels[2].Disabled || panels[2].Index != 3 {
		t.Fatal(list, err)
	}
	module.Enabled = false
	details, err = DescribeProfileModule(profile(module), module.ID)
	if err != nil || json.Unmarshal([]byte(details), &parsed) != nil || parsed.Panels[1].Index != 4 {
		t.Fatal(details, err)
	}
	list, err = DescribeProfileModulePanels(profile(module))
	if err != nil || list != "[]" {
		t.Fatal(list, err)
	}
}

func TestUISurgeModuleZeroTaskIndex(t *testing.T) {
	source := testScriptModule("zero", `[Script]
scheduled = type=cron,cronexp="* * * * *",script-path=helper.js
startup = type=event,event-name=engine-started,script-path=helper.js
helper = type=generic,script-path=helper.js
[Panel]
Dynamic = script-name=helper`)
	profile := moduleTestProfile(t, source)
	for name, describe := range map[string]func() (string, error){
		"standalone": func() (string, error) { return DescribeModule(moduleTestJSON(t, source)) },
		"profile":    func() (string, error) { return DescribeProfileModule(profile, source.ID) },
	} {
		t.Run(name, func(t *testing.T) {
			text, err := describe()
			if err != nil {
				t.Fatal(err)
			}
			var description struct {
				Lines  map[string][]map[string]json.RawMessage `json:"lines"`
				Panels []map[string]json.RawMessage            `json:"panels"`
			}
			if err := json.Unmarshal([]byte(text), &description); err != nil {
				t.Fatal(err)
			}
			lines := description.Lines["script"]
			if len(lines) != 3 || len(description.Panels) != 1 {
				t.Fatal(text)
			}
			for _, line := range append(lines, description.Panels...) {
				if string(line["index"]) != "0" {
					t.Fatalf("zero task index absent or changed: %s", text)
				}
			}
		})
	}
}

func TestUISurgeModuleRejectsWholeInvalidContribution(t *testing.T) {
	for _, extra := range []string{
		"[Unknown]\nname = test", "#!REQUIREMENT=ios", "#!arguments=duplicate:one,duplicate:two",
		"[MITM]\nhostname = %APPEND% broken.test/path", "[MITM]\nskip-server-cert-verify = true",
		"[Rule]\nDOMAIN,sample.test", "[Rule]\nDOMAIN,{{{missing}}},REJECT", "[Rule]\nDOMAIN,sample.test,REJECT,unknown",
		"[Rule]\nIP-CIDR6,192.0.2.0/24,REJECT", "[Rule]\nDEST-PORT,9000-8000,DIRECT", "[Rule]\nNOT,((NETWORK,tcp),(NETWORK,udp)),REJECT",
		"[Rule]\nAND,((DOMAIN,one.test),(DOMAIN,two.test),REJECT", "[Rule]\nRULE-SET,./absent.list,REJECT",
		"[URL Rewrite]\n^https://incomplete.test/", "[Header Rewrite]\n^https://sample.test/ header-add DNT",
		"[Body Rewrite]\nhttp-response . missing", "[Map Local]\n^https://sample.test/ data=missing.bin",
		"[Map Remote]\n^https://incomplete.test/", "[Script]\nbad = type=unknown,script-path=helper.js",
		"[Script]\nbad = type=generic,script-path=helper.js,timeout=-2", "[Script]\nbad = type=generic,script-path=helper.js,script-path=helper.js",
		"[Script]\nbad = type=cron,cronexp=\"bad schedule\",script-path=helper.js", "[Script]\nbad = type=http-request,script-path=helper.js",
		"[Panel]\nMissing = script-name=absent", "[Panel]\nInvalid = title=Title,update-interval=60", "[Panel]\nA = title=A\nA = title=B",
		"[Script]\nhelper = type=generic,script-path=helper.js\n[Panel]\nAmbiguous = script-name=helper",
	} {
		t.Run(extra, func(t *testing.T) {
			source := testScriptModule("invalid", "#!arguments=host:sample.test\n[MITM]\nhostname = %APPEND% {{{host}}}\n[Script]\nhelper = type=generic,script-path=helper.js\n"+extra)
			parsed := readModule(source)
			if !parsed.Supported || parsed.Error == "" || parsed.HasScripts || len(parsed.Lines) != 0 || len(parsed.values) != 0 || len(parsed.Panels) != 0 || parsed.Defaults["host"] != "sample.test" {
				t.Fatal("invalid module partially applied or lost its editable arguments", parsed)
			}
			profile := moduleTestProfile(t, source)
			if err := CheckConfig(profile); err == nil {
				t.Fatal("enabled invalid module admitted", profile)
			}
			if _, err := DescribeProfileModulePanels(profile); err == nil {
				t.Fatal("invalid module admitted by panel expansion")
			}
			source.Enabled = false
			if err := CheckConfig(moduleTestProfile(t, source)); err != nil {
				t.Fatal("disabled invalid module prevented recovery", err)
			}
		})
	}
}

func TestUISurgeModuleArgumentsAndLimits(t *testing.T) {
	source := testSurgeModule("substitute", `#!arguments=first:before,second:after
[Panel]
Panel = title={{{first}}},content={{{second}}}`)
	source.Arguments = map[string]string{"first": "{{{second}}}", "second": ""}
	if parsed := readModule(source); parsed.Error != "" || parsed.Panels[0].Title != "{{{second}}}" || parsed.Panels[0].Content != "" {
		t.Fatal("argument substitution recursed or ignored an explicit empty override", parsed)
	}
	source.Arguments["first"] = "one\n[Rule]\nDOMAIN,two.test,DIRECT"
	if parsed := readModule(source); parsed.Error == "" {
		t.Fatal("multi-line argument admitted")
	}
	source.Content += strings.Repeat("{{{first}}}", 4)
	source.Arguments["first"] = strings.Repeat("x", 1<<20)
	if parsed := readModule(source); !strings.Contains(parsed.Error, "expansion") || len(parsed.Panels) != 0 {
		t.Fatal("expanded module limit not enforced")
	}
	source.Content = "[MITM]\nhostname = sample.test\n#" + strings.Repeat("x", 4<<20)
	if parsed := readModule(source); parsed.Error == "" {
		t.Fatal("oversize module admitted")
	}
}

func TestUISurgeModuleRejectsLegacyDocumentsAndInvalidStorage(t *testing.T) {
	for _, content := range []string{`{"format":"b-box-module","version":1,"mitm":{"hosts":["sample.test"]}}`, "[]", "#!name=No content", "[Rule]\n# no rules"} {
		source := testSurgeModule("unsupported", content)
		parsed := readModule(source)
		if parsed.Error == "" || parsed.HasScripts || len(parsed.Lines) != 0 || len(parsed.Panels) != 0 {
			t.Fatal("unsupported module admitted", parsed)
		}
		profile := moduleTestProfile(t, source)
		if err := CheckConfig(profile); err == nil {
			t.Fatal("unsupported module enabled", content)
		}
		if _, err := NeedsUIMITMCA(profile); err == nil {
			t.Fatal("unsupported module admitted during certificate preflight")
		}
	}
	for _, storage := range []string{
		`{"id":"one","id":"two"}`, `{"id":"one","unknown":true}`,
		`{"id":"one","arguments":{"host":false}}`, `{"id":"one","arguments":{"host":"a","host":"b"}}`,
		`{"id":"one"} {}`, `[]`,
	} {
		if _, err := DescribeModule(storage); err == nil {
			t.Fatal("invalid storage accepted", storage)
		}
	}
	source := testSurgeModule("one", "[MITM]\nhostname = sample.test")
	if err := CheckConfig(moduleTestProfile(t, source, source)); err == nil {
		t.Fatal("duplicate module IDs accepted")
	}
	source.ID = ""
	if err := CheckConfig(moduleTestProfile(t, source)); err == nil {
		t.Fatal("empty module ID accepted")
	}
}

func TestUISurgeModuleRejectsCredentialedURL(t *testing.T) {
	source := testSurgeModule("credentials", "[MITM]\nhostname = sample.test")
	source.URL = "https://user:pass@example.test/mod.sgmodule"
	if parsed := readModule(source); parsed.Error == "" {
		t.Fatal("credentialed remote module URL was accepted")
	}
	task := NewUIHTTPTask()
	defer task.Close()
	if _, err := task.ModuleGet(source.URL, "B-box"); err == nil {
		t.Fatal("ModuleGet accepted credentialed URL")
	}
}

func TestUISurgeModuleRetainsJSONDecoderDepthValidation(t *testing.T) {
	data := []byte(strings.Repeat("[", 10001) + "0" + strings.Repeat("]", 10001))
	var raw json.RawMessage
	standardError := json.Unmarshal(data, &raw)
	if standardError == nil {
		t.Fatal("regression input did not exceed the native JSON decoder depth")
	}
	if _, err := DescribeModule(string(data)); err == nil || err.Error() != standardError.Error() {
		t.Fatalf("module decoding did not retain the native JSON syntax error: %v; expected %v", err, standardError)
	}
}

func TestUISurgeModuleScriptNameOrLegacyDeclaration(t *testing.T) {
	source := testScriptModule("named", `[Script]
Generic task = type=generic,script-path=helper.js,timeout=-1
http-request ^https://example.test/ script-path=https://example.test/file.js?version=1
[Panel]
Status = script-name=Generic task`)
	parsed := readModule(source)
	if parsed.Error != "" || len(parsed.Panels) != 1 || parsed.Panels[0].Index != 0 {
		t.Fatal(parsed)
	}
	scripts := checkedModuleOptions(t, moduleTestProfile(t, source)).Experimental.Scripts
	if scripts.Generic[0].Name != "Generic task" || scripts.Generic[0].TimeoutMS != -1 || scripts.HTTP[0].ScriptPath != "https://example.test/file.js?version=1" {
		t.Fatal(scripts)
	}
}

func TestUISurgeModuleRelativeAttachments(t *testing.T) {
	source := testScriptModule("local", `[Script]
helper = type=generic,script-path=./helper.js
[Map Local]
^https://example\.test/ data=./asset.bin
[Rule]
RULE-SET,./rules.list,REJECT`)
	source.Attachments["asset.bin"] = "AP8="
	source.Attachments["rules.list"] = base64.StdEncoding.EncodeToString([]byte("DOMAIN,example.test"))
	options := checkedModuleOptions(t, moduleTestProfile(t, source))
	if options.Experimental.Scripts.Generic[0].Source != "$done();" || options.Experimental.HTTPRewrite.MapLocal[0].Data != "AP8=" {
		t.Fatal(options.Experimental)
	}
	if rules := options.Route.RuleSet[0].InlineOptions.Rules; len(rules) != 1 || !slices.Equal(rules[0].DefaultOptions.Domain, []string{"example.test"}) {
		t.Fatal(rules)
	}
	for _, name := range []string{"./../helper.js", "./dir/../helper.js", ".//helper.js", `./..\helper.js`} {
		source.Attachments[name] = source.Attachments["helper.js"]
		if _, _, err := moduleResource(source, name); err == nil {
			t.Fatalf("accepted non-local attachment path %q", name)
		}
	}
	// One excess byte can fit in the same Base64 length as the exact limit.
	source.Attachments["asset.bin"] = base64.StdEncoding.EncodeToString(make([]byte, moduleTextLimit+1))
	if _, _, err := moduleResource(source, "./asset.bin"); err == nil {
		t.Fatal("accepted oversize attachment")
	}
}

func TestUISurgeModuleLegacyScriptTags(t *testing.T) {
	source := testScriptModule("tagged", `[Script]
cron "0 8 * * *" script-path=https://example.test/daily.js, tag=Daily
http-request ^https://example\.test/ tag="First, second",script-path=./helper.js
event engine-started script-path=helper.js`)
	scripts := checkedModuleOptions(t, moduleTestProfile(t, source)).Experimental.Scripts
	if scripts.Cron[0].Name != "Daily" || scripts.Cron[0].Cron != "0 8 * * *" || scripts.HTTP[0].Name != "First, second" || scripts.Event[0].Name != "helper.js" {
		t.Fatal(scripts)
	}
	for _, tag := range []string{"tag=", "tag=one,tag=two"} {
		source.Content = "[Script]\ncron \"0 8 * * *\" script-path=helper.js," + tag
		if parsed := readModule(source); parsed.Error == "" {
			t.Fatalf("accepted invalid legacy script tag %q", tag)
		}
	}
}
