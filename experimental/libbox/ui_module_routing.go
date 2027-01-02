package libbox

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/common/surgemodule"
	C "github.com/sagernet/sing-box/constant"
)

type moduleRuleSet struct {
	surgemodule.Preparation
	tag, kind, interval string
}

func (p *surgeModule) parseRule(line string) error {
	rule, policy, preparation, err := surgemodule.ParseRule(line, p.moduleSet)
	if err != nil {
		return err
	}
	switch strings.ToUpper(policy) {
	case "DIRECT":
		p.direct = true
		rule["outbound"] = "DIRECT"
	case "REJECT":
		rule["action"] = "reject"
	case "REJECT-DROP":
		rule["action"], rule["method"] = "reject", "drop"
	case "REJECT-NO-DROP":
		rule["action"], rule["no_drop"] = "reject", true
	default:
		if strings.HasPrefix(strings.ToUpper(policy), "REJECT-") {
			return fmt.Errorf("unsupported reject policy: %s", policy)
		}
		rule["outbound"] = policy
	}
	if preparation.Sniff && !p.routeSniff {
		p.add("route", "rules", moduleObject{"action": "sniff"})
		p.routeSniff = true
	}
	if preparation.Resolve && !p.routeResolve {
		p.add("route", "rules", moduleObject{"action": "resolve", "route_only": true})
		p.routeResolve = true
	}
	p.add("route", "rules", rule)
	return nil
}

// Named Surge sets extend the profile. Only downloaded lists and attachments
// use private tags. The registry belongs to a single expansion.
type moduleInlineSet struct {
	surgemodule.Preparation
	entry   moduleObject
	emitted bool
}

func profileInlineSets(root moduleObject) map[string]*moduleInlineSet {
	sets := make(map[string]*moduleInlineSet)
	route, _ := root["route"].(moduleObject)
	entries, _ := route["rule_set"].([]any)
	for _, raw := range entries {
		entry, _ := raw.(moduleObject)
		kind, _ := entry["type"].(string)
		if kind != "" && kind != "inline" {
			continue
		}
		tag, _ := entry["tag"].(string)
		if tags, ok := entry["tag"].([]any); ok && len(tags) == 1 {
			tag, _ = tags[0].(string)
		}
		if tag != "" {
			sets[tag] = &moduleInlineSet{entry: entry, emitted: true,
				Preparation: surgemodule.Preparation{Resolve: inlineSetUsesIP(entry)}}
		}
	}
	return sets
}

func inlineSetUsesIP(entry moduleObject) bool {
	rules, _ := entry["rules"].([]any)
	for _, raw := range rules {
		rule, _ := raw.(moduleObject)
		if rule["ip_cidr"] != nil || inlineSetUsesIP(rule) {
			return true
		}
	}
	return false
}

func (p *surgeModule) extendInlineSet(name string, lines []string) error {
	rules, prep, err := surgemodule.ParseSet(slices.Values(lines), false)
	if err != nil {
		return err
	}
	set := p.inlineSets[name]
	if set == nil {
		set = &moduleInlineSet{entry: moduleObject{"type": "inline", "tag": name}}
		p.inlineSets[name] = set
	}
	existing, _ := set.entry["rules"].([]any)
	for _, rule := range rules {
		existing = append(existing, rule)
	}
	set.entry["rules"] = existing
	set.Resolve = set.Resolve || prep.Resolve
	set.Sniff = set.Sniff || prep.Sniff
	return nil
}

func (p *surgeModule) moduleSet(kind, value, interval string) (string, surgemodule.Preparation, error) {
	if set, ok := p.routeSets[value]; ok {
		if set.kind != kind || set.interval != interval {
			return "", set.Preparation, fmt.Errorf("conflicting rule set references for %q", value)
		}
		return set.tag, set.Preparation, nil
	}
	set := moduleRuleSet{kind: kind, interval: interval, tag: fmt.Sprintf("%s_set_%x", moduleStorageNamespace(p.source.ID), sha256.Sum256([]byte(value)))}
	entry := moduleObject{"tag": set.tag}
	var lines []string
	var remote string
	if kind == "RULE-SET" && value == "SYSTEM" {
		return "", set.Preparation, fmt.Errorf("Surge SYSTEM policies are unavailable on Android")
	} else if kind == "RULE-SET" && value == "LAN" {
		lines = []string{"DOMAIN-SUFFIX,local", "IP-CIDR,0.0.0.0/8", "IP-CIDR,10.0.0.0/8", "IP-CIDR,100.64.0.0/10", "IP-CIDR,127.0.0.0/8", "IP-CIDR,169.254.0.0/16", "IP-CIDR,172.16.0.0/12", "IP-CIDR,192.0.0.0/24", "IP-CIDR,192.0.2.0/24", "IP-CIDR,192.168.0.0/16", "IP-CIDR,224.0.0.0/4", "IP-CIDR6,::1/128", "IP-CIDR6,fc00::/7", "IP-CIDR6,fe80::/10"}
	} else if inline := p.inlineSets[value]; inline != nil {
		if kind != "RULE-SET" || interval != "" {
			return "", set.Preparation, fmt.Errorf("expected RULE-SET without update-interval for inline set %q", value)
		}
		p.emitInlineSet(inline)
		return value, inline.Preparation, nil
	} else {
		// Standalone previews lack the other modules and the base profile.
		// A dotted name can be a shared tag too. Resolve it at preflight.
		_, attached := p.source.Attachments[value]
		if kind == "RULE-SET" && interval == "" && !attached && !strings.ContainsAny(value, "/:\\?#") {
			if !p.profile {
				return value, set.Preparation, nil
			}
			// Disabling the provider must not turn an unresolved name into
			// an implicit download. Use ./name for an extensionless file.
			if path.Ext(value) == "" {
				return "", set.Preparation, fmt.Errorf("unknown inline rule set %q", value)
			}
		}
		address, encoded, err := p.resource(value)
		if err != nil {
			return "", set.Preparation, err
		}
		remote = address
		if remote == "" {
			data, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				return "", set.Preparation, err
			}
			lines = strings.Split(string(data), "\n")
		}
	}
	if remote != "" {
		entry["type"], entry["url"] = "remote", remote
		if interval != "" {
			entry["update_interval"] = interval
		}
		if kind == "DOMAIN-SET" {
			entry["format"] = C.RuleSetFormatSurgeDomain
		} else {
			entry["format"] = C.RuleSetFormatSurge
			// The remote list can gain IP matches on any refresh.
			set.Resolve = true
		}
	} else {
		if interval != "" {
			return "", set.Preparation, fmt.Errorf("update-interval requires a remote rule set")
		}
		rules, prep, err := surgemodule.ParseSet(slices.Values(lines), kind == "DOMAIN-SET")
		if err != nil {
			return "", prep, err
		}
		set.Preparation = prep
		entry["type"], entry["rules"] = "inline", rules
	}
	if p.routeSets == nil {
		p.routeSets = map[string]moduleRuleSet{}
	}
	p.routeSets[value] = set
	p.add("route", "rule_set", entry)
	return set.tag, set.Preparation, nil
}

// Emit once, at the first reference or declaration. Only declaration lines
// count toward the inline rule set entries displayed in module details.
func (p *surgeModule) emitInlineSet(set *moduleInlineSet) {
	if !set.emitted {
		p.values["route.rule_set"] = append(p.values["route.rule_set"], set.entry)
		set.emitted = true
	}
}
