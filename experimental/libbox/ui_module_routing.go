package libbox

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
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

// A single definition can be used by multiple rules or referenced before its
// declaration. Keep generated tags private to the module, including downloads.
func (p *surgeModule) moduleSet(kind, value, interval string) (string, surgemodule.Preparation, error) {
	if set, ok := p.routeSets[value]; ok {
		if set.kind != kind || set.interval != interval {
			return "", set.Preparation, fmt.Errorf("conflicting rule set references for %q", value)
		}
		return set.tag, set.Preparation, nil
	}
	set := moduleRuleSet{kind: kind, interval: interval, tag: fmt.Sprintf("%s_set_%x", moduleStorageNamespace(p.source.ID), sha256.Sum256([]byte(value)))}
	entry := moduleObject{"tag": set.tag}
	lines, inline := p.inlineSets[value]
	var remote string
	if inline {
		if kind != "RULE-SET" {
			return "", set.Preparation, fmt.Errorf("expected RULE-SET for inline set %q", value)
		}
	} else if kind == "RULE-SET" && value == "SYSTEM" {
		return "", set.Preparation, fmt.Errorf("Surge SYSTEM policies are unavailable on Android")
	} else if kind == "RULE-SET" && value == "LAN" {
		lines = []string{"DOMAIN-SUFFIX,local", "IP-CIDR,0.0.0.0/8", "IP-CIDR,10.0.0.0/8", "IP-CIDR,100.64.0.0/10", "IP-CIDR,127.0.0.0/8", "IP-CIDR,169.254.0.0/16", "IP-CIDR,172.16.0.0/12", "IP-CIDR,192.0.0.0/24", "IP-CIDR,192.0.2.0/24", "IP-CIDR,192.168.0.0/16", "IP-CIDR,224.0.0.0/4", "IP-CIDR6,::1/128", "IP-CIDR6,fc00::/7", "IP-CIDR6,fe80::/10"}
	} else {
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

func (p *surgeModule) addInlineRuleSet(name string) error {
	if _, ok := p.routeSets[name]; ok {
		return nil
	}
	_, _, err := p.moduleSet("RULE-SET", name, "")
	return err
}
