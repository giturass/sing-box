// Package surgemodule converts Surge match conditions to native sing-box
// fields. Module imports and remote rule set refreshes share this parser.
package surgemodule

import (
	"fmt"
	"iter"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type Condition = map[string]any

type Preparation struct {
	Sniff, Resolve bool
}

// Lookup resolves a rule set reference in the enclosing module.
type Lookup func(kind, value, interval string) (tag string, prep Preparation, err error)

func ParseRule(line string, lookup Lookup) (Condition, string, Preparation, error) {
	var prep Preparation
	fields, err := moduleRuleFields(moduleRuleText(line))
	if err != nil {
		return nil, "", prep, err
	}
	if len(fields) < 3 || fields[2] == "" {
		return nil, "", prep, fmt.Errorf("expected rule type, value and policy")
	}
	condition, err := lookup.moduleCondition(fields[0], fields[1], fields[3:], 0, &prep)
	return condition, fields[2], prep, err
}

// ParseSet groups single-field alternatives so large lists can use sing-box's
// domain and IP indexes. Logical expressions retain their original structure.
func ParseSet(lines iter.Seq[string], domainsOnly bool) ([]Condition, Preparation, error) {
	var prep Preparation
	var rules []Condition
	groups := map[string][]any{}
	var keys []string
	number := 0
	for line := range lines {
		number++
		if !utf8.ValidString(line) {
			return nil, prep, fmt.Errorf("rule set line %d: invalid UTF-8", number)
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		line = moduleRuleText(line)
		var rule Condition
		var err error
		if domainsOnly {
			if domain, suffix := strings.CutPrefix(line, "."); suffix {
				rule, err = Domain("DOMAIN-SUFFIX", domain)
			} else {
				rule, err = Domain("DOMAIN", line)
			}
		} else {
			rule, err = Lookup(nil).moduleSubrule(line, 0, &prep)
		}
		if err != nil {
			return nil, prep, fmt.Errorf("rule set line %d: %w", number, err)
		}
		if len(rule) != 1 {
			rules = append(rules, rule)
			continue
		}
		for k, v := range rule {
			if _, ok := groups[k]; !ok {
				keys = append(keys, k)
			}
			groups[k] = append(groups[k], v)
		}
	}
	for _, k := range keys {
		rules = append(rules, Condition{k: groups[k]})
	}
	if len(rules) == 0 {
		return nil, prep, fmt.Errorf("empty Surge rule set")
	}
	return rules, prep, nil
}

// Preserve regex escapes and empty fields. Quotes protect commas in script
// arguments, cron expressions, panel text and parameter defaults.
func SplitFields(line string) ([]string, error) {
	var fields []string
	start := 0
	quoted, escaped := false, false
	for i, c := range line {
		switch {
		case escaped:
			escaped = false
		case c == '\\':
			escaped = true
		case c == '"':
			quoted = !quoted
		case c == ',' && !quoted:
			fields = append(fields, Unquote(line[start:i]))
			start = i + 1
		}
	}
	if quoted {
		return nil, fmt.Errorf("unterminated quoted field")
	}
	return append(fields, Unquote(line[start:])), nil
}

func Unquote(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		return strings.ReplaceAll(value[1:len(value)-1], `\"`, `"`)
	}
	return value
}

// Comment markers need preceding whitespace. Keep URL schemes, fragments,
// and quoted policy names intact.
func moduleRuleText(line string) string {
	quoted, escaped := false, false
	for i, c := range line {
		switch {
		case escaped:
			escaped = false
		case c == '\\':
			escaped = true
		case c == '"':
			quoted = !quoted
		case !quoted && i > 0 && (line[i-1] == ' ' || line[i-1] == '\t'):
			if c == '#' || c == ';' || strings.HasPrefix(line[i:], "//") {
				return strings.TrimSpace(line[:i])
			}
		}
	}
	return line
}

// A logical expression is one field, even when a nested quoted payload
// contains commas or unmatched parentheses.
func moduleRuleFields(line string) ([]string, error) {
	kind, rest, _ := strings.Cut(line, ",")
	kind = strings.ToUpper(strings.TrimSpace(kind))
	switch kind {
	case "AND", "OR", "NOT":
		group, tail, err := moduleRuleGroup(rest)
		if err != nil {
			return nil, err
		}
		fields := []string{kind, group}
		if tail == "" {
			return fields, nil
		}
		options, err := SplitFields(tail)
		return append(fields, options...), err
	default:
		return SplitFields(line)
	}
}

func moduleRuleGroup(text string) (string, string, error) {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "(") {
		return "", "", fmt.Errorf("expected a parenthesized rule")
	}
	depth := 0
	quoted, escaped := false, false
	for i, c := range text {
		switch {
		case escaped:
			escaped = false
		case c == '\\':
			escaped = true
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				tail := strings.TrimSpace(text[i+1:])
				if tail != "" && (!strings.HasPrefix(tail, ",") || strings.TrimSpace(tail[1:]) == "") {
					return "", "", fmt.Errorf("invalid text after rule group")
				}
				return strings.TrimSpace(text[1:i]), strings.TrimSpace(strings.TrimPrefix(tail, ",")), nil
			}
		}
	}
	return "", "", fmt.Errorf("unclosed rule group")
}

func (p Lookup) moduleCondition(kind, value string, flags []string, depth int, preparation *Preparation) (Condition, error) {
	kind = strings.ToUpper(kind)
	if value == "" {
		return nil, fmt.Errorf("empty value for %s", kind)
	}
	var noResolve bool
	var interval string
	for _, flag := range flags {
		switch f := strings.ToLower(flag); {
		case f == "no-resolve":
			noResolve = true
		case f == "extended-matching":
			preparation.Sniff = true
		case strings.HasPrefix(f, "update-interval=") && (kind == "RULE-SET" || kind == "DOMAIN-SET"):
			seconds, err := strconv.ParseInt(strings.TrimPrefix(f, "update-interval="), 10, 64)
			if err != nil || seconds <= 0 || seconds > int64((1<<63-1)/time.Second) || interval != "" {
				return nil, fmt.Errorf("invalid rule set update-interval")
			}
			interval = fmt.Sprintf("%ds", seconds)
		default:
			return nil, fmt.Errorf("unsupported %s option: %s", kind, flag)
		}
	}
	switch kind {
	case "AND", "OR", "NOT":
		if depth >= 10 {
			return nil, fmt.Errorf("logical rule nesting exceeds 10 levels")
		}
		var children []Condition
		var nested Preparation
		for value != "" {
			part, rest, err := moduleRuleGroup(value)
			if err != nil {
				return nil, err
			}
			child, err := p.moduleSubrule(part, depth+1, &nested)
			if err != nil {
				return nil, err
			}
			children = append(children, child)
			value = rest
		}
		preparation.Resolve = preparation.Resolve || nested.Resolve && !noResolve
		preparation.Sniff = preparation.Sniff || nested.Sniff
		if kind == "NOT" {
			if len(children) != 1 {
				return nil, fmt.Errorf("NOT requires exactly one sub-rule")
			}
			return Condition{"type": "logical", "mode": "and", "invert": true, "rules": children}, nil
		}
		return Condition{"type": "logical", "mode": strings.ToLower(kind), "rules": children}, nil
	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD":
		return Domain(kind, value)
	case "DOMAIN-KEYWORD":
		return Condition{"domain_keyword": strings.ToLower(value)}, nil
	case "DOMAIN-REGEX":
		if _, err := regexp.Compile(value); err != nil {
			return nil, err
		}
		return Condition{"domain_regex": value}, nil
	case "IP-CIDR", "IP-CIDR6", "SRC-IP", "SRC-IP-CIDR":
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			address, err := netip.ParseAddr(value)
			if err != nil || address.Zone() != "" {
				return nil, fmt.Errorf("invalid address or CIDR for %s", kind)
			}
			prefix = netip.PrefixFrom(address, address.BitLen())
		}
		if strings.HasPrefix(kind, "SRC-") {
			return Condition{"source_ip_cidr": prefix.Masked().String()}, nil
		}
		if (kind == "IP-CIDR6") != prefix.Addr().Is6() {
			return nil, fmt.Errorf("wrong address family for %s", kind)
		}
		preparation.Resolve = preparation.Resolve || !noResolve
		return Condition{"ip_cidr": prefix.Masked().String()}, nil
	case "DEST-PORT", "DST-PORT", "SRC-PORT":
		return modulePortCondition(value, kind == "SRC-PORT")
	case "PROCESS-NAME", "PROCESS-PATH", "PACKAGE-NAME":
		if kind == "PROCESS-NAME" && strings.HasPrefix(value, "/") {
			kind = "PROCESS-PATH"
		}
		return Condition{strings.ToLower(strings.ReplaceAll(kind, "-", "_")): value}, nil
	case "MAC-ADDRESS":
		addr, err := net.ParseMAC(value)
		if p == nil || err != nil || len(addr) != 6 {
			return nil, fmt.Errorf("invalid or unsupported MAC-ADDRESS")
		}
		return Condition{"source_mac_address": addr.String()}, nil
	case "NETWORK", "PROTOCOL":
		protocol := strings.ToLower(value)
		switch protocol {
		case "tcp", "udp", "icmp":
			return Condition{"network": protocol}, nil
		case "http", "quic", "stun", "tls":
			if kind == "PROTOCOL" && p != nil {
				preparation.Sniff = true
				return Condition{"protocol": protocol}, nil
			}
		}
		return nil, fmt.Errorf("unsupported %s value: %s", kind, value)
	case "SUBNET":
		key, arg, _ := strings.Cut(value, ":")
		switch strings.ToUpper(key) {
		case "SSID":
			if arg != "" && !strings.ContainsAny(arg, "*?") {
				return Condition{"wifi_ssid": arg}, nil
			}
		case "BSSID":
			if addr, err := net.ParseMAC(arg); err == nil && len(addr) == 6 {
				return Condition{"wifi_bssid": addr.String()}, nil
			}
		case "TYPE":
			switch network := strings.ToLower(arg); network {
			case "wifi", "cellular":
				return Condition{"network_type": network}, nil
			case "wired":
				return Condition{"network_type": "ethernet"}, nil
			}
		}
		return nil, fmt.Errorf("unsupported SUBNET expression")
	case "RULE-SET", "DOMAIN-SET":
		if p == nil {
			return nil, fmt.Errorf("nested rule sets are unsupported")
		}
		tag, set, err := p(kind, value, interval)
		if err != nil {
			return nil, err
		}
		preparation.Resolve = preparation.Resolve || set.Resolve && !noResolve
		preparation.Sniff = preparation.Sniff || set.Sniff
		return Condition{"rule_set": tag}, nil
	default:
		return nil, fmt.Errorf("unsupported rule type: %s", kind)
	}
}

func (p Lookup) moduleSubrule(line string, depth int, preparation *Preparation) (Condition, error) {
	fields, err := moduleRuleFields(line)
	if err != nil {
		return nil, err
	}
	if len(fields) < 2 {
		return nil, fmt.Errorf("expected rule type and value")
	}
	return p.moduleCondition(fields[0], fields[1], fields[2:], depth, preparation)
}

var moduleDomainLabel = regexp.MustCompile("^[a-z0-9_?*-]+$")

func Domain(kind, value string) (Condition, error) {
	value = strings.ToLower(strings.TrimSuffix(value, "."))
	if len(value) > 253 || kind != "DOMAIN-WILDCARD" && strings.ContainsAny(value, "*?") {
		return nil, fmt.Errorf("invalid %s pattern", kind)
	}
	for label := range strings.SplitSeq(value, ".") {
		if len(label) > 63 || !moduleDomainLabel.MatchString(label) {
			return nil, fmt.Errorf("invalid %s label", kind)
		}
	}
	switch kind {
	case "DOMAIN":
		return Condition{"domain": value}, nil
	case "DOMAIN-SUFFIX":
		return Condition{"domain_suffix": value}, nil
	default:
		pattern := strings.ReplaceAll(regexp.QuoteMeta(value), "\\*", ".*")
		return Condition{"domain_regex": "^" + strings.ReplaceAll(pattern, "\\?", ".") + "$"}, nil
	}
}

func modulePortCondition(value string, source bool) (Condition, error) {
	key := "port"
	if source {
		key = "source_port"
	}
	left, right, span := strings.Cut(value, "-")
	var start, end int
	if span {
		first, err1 := strconv.ParseUint(left, 10, 16)
		last, err2 := strconv.ParseUint(right, 10, 16)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("invalid port range")
		}
		start, end = int(first), int(last)
	} else {
		num := strings.TrimLeft(value, "<>=")
		port, err := strconv.ParseUint(num, 10, 16)
		if err != nil || port < 1 {
			return nil, fmt.Errorf("invalid port")
		}
		switch strings.TrimSuffix(value, num) {
		case "":
			return Condition{key: port}, nil
		case ">=":
			start, end = int(port), 65535
		case ">":
			start, end = int(port)+1, 65535
		case "<=":
			start, end = 1, int(port)
		case "<":
			start, end = 1, int(port)-1
		default:
			return nil, fmt.Errorf("invalid port comparison")
		}
	}
	if start < 1 || end > 65535 || start > end {
		return nil, fmt.Errorf("invalid port range")
	}
	return Condition{key + "_range": fmt.Sprintf("%d:%d", start, end)}, nil
}
