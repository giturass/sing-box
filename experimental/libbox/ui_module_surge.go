package libbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/sagernet/sing-box/common/surgemodule"
	"github.com/sagernet/sing-box/experimental/httpdebug"
	"github.com/sagernet/sing-box/option"
)

const moduleTextLimit = 4 << 20

type surgeModule struct {
	moduleDescription
	source                   option.ModuleOptions
	resourceBytes            int
	current                  surgeLine
	routeSets                map[string]moduleRuleSet
	lines                    []surgeLine
	inlineSets               map[string]*moduleInlineSet
	profile                  bool
	dnsServers               map[string]string
	dnsBootstrap             *option.DomainResolveOptions
	routeSniff, routeResolve bool
}

type surgeLine struct {
	number        int
	section, text string
}

func (l surgeLine) wrap(err error) error {
	return fmt.Errorf("line %d [%s]: %w", l.number, l.section, err)
}

func (p *surgeModule) collect() error {
	if p.source.URL != "" {
		base, err := url.Parse(p.source.URL)
		if err != nil || base.Hostname() == "" || (base.Scheme != "https" && base.Scheme != "http") || base.User != nil {
			return fmt.Errorf("invalid module URL")
		}
	}
	content := strings.TrimPrefix(p.source.Content, "\ufeff")
	if !utf8.ValidString(content) || strings.IndexByte(content, 0) >= 0 || len(content) > moduleTextLimit {
		return fmt.Errorf("module must be UTF-8 text no larger than %d bytes", moduleTextLimit)
	}
	// Declarations can occur after their first use. Collect parameters and
	// section names before interpreting any rules or resolving attachments.
	var lines []surgeLine
	var section string
	number := 0
	for raw := range strings.SplitSeq(content, "\n") {
		number++
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "#!") {
			if err := p.metadata(strings.TrimSpace(line[2:])); err != nil {
				return fmt.Errorf("line %d: %w", number, err)
			}
			continue
		}
		if moduleComment(line) {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			switch lower := strings.ToLower(section); lower {
			case "mitm", "rule", "host", "url rewrite", "header rewrite", "body rewrite", "map local", "map remote", "script", "panel":
				section = lower
			default:
				if !strings.HasPrefix(lower, "ruleset ") {
					return fmt.Errorf("line %d: unsupported Surge section [%s]", number, section)
				}
				section = "ruleset " + strings.TrimSpace(section[len("ruleset "):])
			}
			p.Supported = true
			continue
		}
		if section == "" {
			return fmt.Errorf("line %d: expected a Surge module section", number)
		}
		if upper := strings.ToUpper(line); strings.Contains(upper, "#!REQUIREMENT") || strings.Contains(upper, "//!REQUIREMENT") {
			return fmt.Errorf("line %d: Surge line requirements cannot be evaluated", number)
		}
		lines = append(lines, surgeLine{number, section, line})
	}
	for name, value := range p.Defaults {
		if override, ok := p.source.Arguments[name]; ok {
			if strings.ContainsAny(override, "\x00\r\n") {
				return fmt.Errorf("invalid module argument %q", name)
			}
			value = override
		}
		p.Arguments[name] = value
	}
	local := map[string][]string{}
	remaining := moduleTextLimit
	for i := range lines {
		l := &lines[i]
		p.current = *l
		text, err := p.fill(l.text, &remaining)
		if err != nil {
			return l.wrap(err)
		}
		l.text = strings.TrimSpace(text)
		if moduleComment(l.text) {
			continue
		}
		if name, ok := strings.CutPrefix(l.section, "ruleset "); ok {
			local[name] = append(local[name], l.text)
		}
	}
	for name, entries := range local {
		if err := p.extendInlineSet(name, entries); err != nil {
			return fmt.Errorf("[Ruleset %s]: %w", name, err)
		}
	}
	p.lines = lines
	return nil
}

func (p *surgeModule) parse(ctx context.Context) error {
	for _, line := range p.lines {
		if moduleComment(line.text) {
			continue
		}
		p.current = line
		if err := p.parseLine(line); err != nil {
			return line.wrap(err)
		}
	}
	if len(p.Lines) == 0 {
		return fmt.Errorf("no configuration entries in Surge module")
	}
	if err := p.bindPanels(); err != nil {
		return err
	}
	contributions := moduleObject{}
	for path, items := range p.values {
		section, key, _ := strings.Cut(path, ".")
		parent := contributions
		if section == "scripts" || section == "http_rewrite" {
			parent = moduleChild(parent, "experimental")
		}
		moduleChild(parent, section)[key] = items
	}
	// Use the actual sing-box decoders and processing compilers, without
	// downloading resources, running scripts or mutating the stored profile.
	encoded, err := json.Marshal(contributions)
	if err != nil {
		return err
	}
	if _, err = parseConfig(ctx, string(encoded)); err != nil {
		return fmt.Errorf("invalid Surge module contribution: %w", err)
	}
	return nil
}

func moduleComment(line string) bool {
	return line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//")
}

func (p *surgeModule) metadata(line string) error {
	key, value, _ := strings.Cut(line, "=")
	value = strings.TrimSpace(value)
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "name":
		if value != "" {
			p.Name = value
		}
	case "desc":
		p.Description = strings.ReplaceAll(value, `\n`, "\n")
	case "arguments":
		fields, err := surgemodule.SplitFields(value)
		if err != nil {
			return err
		}
		for _, field := range fields {
			name, def, _ := strings.Cut(field, ":")
			name = strings.TrimSpace(name)
			if name == "" || strings.ContainsAny(name, "{} \t\r\n=") {
				return fmt.Errorf("invalid module parameter %q", name)
			}
			if _, exists := p.Defaults[name]; exists {
				return fmt.Errorf("duplicate module parameter %q", name)
			}
			p.Defaults[name] = surgemodule.Unquote(def)
		}
	case "requirement":
		return fmt.Errorf("Surge platform requirements cannot be evaluated")
	default:
		if strings.HasPrefix(strings.ToUpper(line), "REQUIREMENT ") {
			return fmt.Errorf("Surge platform requirements cannot be evaluated")
		}
	}
	return nil
}

// Substitute exactly once. Charge the expanded bytes before copying to keep a
// repeated reference from multiplying an arbitrarily large parameter value.
func (p *surgeModule) fill(line string, remaining *int) (string, error) {
	var b strings.Builder
	for {
		prefix, rest, ok := strings.Cut(line, "{{{")
		*remaining -= len(prefix)
		if *remaining < 0 {
			return "", fmt.Errorf("module expansion exceeds %d bytes", moduleTextLimit)
		}
		if !ok && b.Len() == 0 {
			return prefix, nil
		}
		b.WriteString(prefix)
		if !ok {
			return b.String(), nil
		}
		name, tail, closed := strings.Cut(rest, "}}}")
		if !closed {
			return "", fmt.Errorf("unclosed module parameter")
		}
		value, declared := p.Arguments[name]
		if !declared {
			if name != "GATEWAY_ADDRESS" || p.current.section != "url rewrite" {
				return "", fmt.Errorf("unknown module parameter %q", name)
			}
			value = "{{{GATEWAY_ADDRESS}}}"
		}
		*remaining -= len(value)
		if *remaining < 0 {
			return "", fmt.Errorf("module expansion exceeds %d bytes", moduleTextLimit)
		}
		b.WriteString(value)
		line = tail
	}
}

func (p *surgeModule) parseLine(l surgeLine) error {
	line := l.text
	switch l.section {
	case "mitm":
		return p.parseMITM(line)
	case "host":
		return p.parseHost(line)
	case "rule":
		return p.parseRule(line)
	case "script":
		return p.parseScript(line)
	case "panel":
		return p.parsePanel(line)
	case "map local":
		return p.parseMapLocal(line)
	case "map remote":
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return fmt.Errorf("expected pattern and replacement")
		}
		p.add("http_rewrite", "map_remote", moduleObject{"pattern": fields[0], "replacement": fields[1]})
	case "url rewrite", "header rewrite", "body rewrite":
		if l.section == "url rewrite" {
			fields := strings.Fields(line)
			if len(fields) == 2 && strings.HasPrefix(strings.ToLower(fields[1]), "reject") {
				p.add("http_rewrite", "url_rewrite", moduleObject{"pattern": surgemodule.Unquote(fields[0]), "action": strings.ToLower(fields[1])})
				return nil
			}
		}
		// Keep the line intact for the core's existing Surge line decoders,
		// including jq and multiple body substitutions in a single rule.
		p.record("http_rewrite", strings.ReplaceAll(l.section, " ", "_"), line)
	default:
		p.emitInlineSet(p.inlineSets[strings.TrimPrefix(l.section, "ruleset ")])
		p.Lines["rule sets"] = append(p.Lines["rule sets"], moduleLine{Text: line, number: l.number})
	}
	return nil
}

func (p *surgeModule) add(section, key string, entry moduleObject) {
	p.record(section, key, entry)
}

func (p *surgeModule) record(section, key string, value any) {
	path := section + "." + key
	line := moduleLine{Text: p.current.text, number: p.current.number}
	group := strings.ReplaceAll(key, "_", " ")
	switch section {
	case "dns":
		group = "dns " + key
	case "route":
		group = "rule"
		if key == "rule_set" {
			group = "rule sets"
		}
	case "scripts":
		group, line.Kind, line.Index = "script", key, len(p.values[path])
		line.Disabled, _ = value.(moduleObject)["disabled"].(bool)
		p.HasScripts = true
	}
	p.values[path] = append(p.values[path], value)
	// A Host entry can generate both A and AAAA rules, and a single routing
	// line can also contribute a preparatory sniff or resolve action.
	lines := p.Lines[group]
	if len(lines) == 0 || lines[len(lines)-1].number != line.number {
		p.Lines[group] = append(lines, line)
	}
}

type moduleHostEdit struct {
	mode  string
	hosts []any
}

func (p *surgeModule) parseMITM(line string) error {
	key, value, ok := strings.Cut(line, "=")
	if !ok || !strings.EqualFold(strings.TrimSpace(key), "hostname") {
		return fmt.Errorf("only MITM hostname is supported")
	}
	value = strings.TrimSpace(value)
	var edit moduleHostEdit
	for _, marker := range []string{"%APPEND%", "%INSERT%"} {
		if len(value) >= len(marker) && strings.EqualFold(value[:len(marker)], marker) {
			edit.mode, value = marker, strings.TrimSpace(value[len(marker):])
			break
		}
	}
	for item := range strings.SplitSeq(value, ",") {
		host, err := httpdebug.NormalizeMITMHost(strings.TrimSpace(item))
		if err != nil {
			return err
		}
		p.Lines["mitm"] = append(p.Lines["mitm"], moduleLine{Text: host})
		edit.hosts = append(edit.hosts, host)
	}
	p.hostEdits = append(p.hostEdits, edit)
	return nil
}

func applyModuleHosts(existing []any, edits []moduleHostEdit) []any {
	// Keep inserts separate so a long sequence of %INSERT% lines is linear.
	var front [][]any
	for _, edit := range edits {
		switch edit.mode {
		case "%APPEND%":
			existing = append(existing, edit.hosts...)
		case "%INSERT%":
			front = append(front, edit.hosts)
		default:
			existing, front = edit.hosts, nil
		}
	}
	if len(front) == 0 {
		return existing
	}
	var result []any
	for i := len(front) - 1; i >= 0; i-- {
		result = append(result, front[i]...)
	}
	return append(result, existing...)
}
