package libbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/sagernet/sing-box/option"
)

type moduleObject = map[string]any

type moduleLine struct {
	number   int
	Text     string `json:"text"`
	Issue    string `json:"issue,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Index    int    `json:"index"`
	Disabled bool   `json:"disabled,omitempty"`
}

type moduleDescription struct {
	Name        string                  `json:"name"`
	Description string                  `json:"description"`
	Supported   bool                    `json:"supported"`
	Error       string                  `json:"error,omitempty"`
	Lines       map[string][]moduleLine `json:"lines"`
	HasScripts  bool                    `json:"hasScripts"`
	Panels      []modulePanel           `json:"panels,omitempty"`
	values      map[string][]any
	hostEdits   []moduleHostEdit
	direct      bool
	Defaults    map[string]string `json:"defaults,omitempty"`
	Arguments   map[string]string `json:"arguments,omitempty"`
	invalid     error
}

// Decode with UseNumber throughout and reject duplicate keys and trailing JSON
// before native option decoders receive a contribution.
func decodeModuleJSON(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("module JSON must be UTF-8")
	}
	// Token walks delimiters without the standard scanner's nesting check.
	// Validate the full document first to retain encoding/json syntax bounds.
	if !json.Valid(data) {
		var raw json.RawMessage
		if err := json.Unmarshal(data, &raw); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("invalid module JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value func() (any, error)
	value = func() (any, error) {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		switch token {
		case json.Delim('{'):
			object := moduleObject{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, fmt.Errorf("invalid module JSON object key")
				}
				if _, exists := object[key]; exists {
					return nil, fmt.Errorf("duplicate module JSON key: %s", key)
				}
				object[key], err = value()
				if err != nil {
					return nil, err
				}
			}
			_, err := decoder.Token()
			return object, err
		case json.Delim('['):
			items := []any{}
			for decoder.More() {
				item, err := value()
				if err != nil {
					return nil, err
				}
				items = append(items, item)
			}
			_, err := decoder.Token()
			return items, err
		default:
			if _, delimiter := token.(json.Delim); delimiter {
				return nil, fmt.Errorf("invalid module JSON delimiter")
			}
			return token, nil
		}
	}
	result, err := value()
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("unexpected trailing module JSON")
		}
		return nil, err
	}
	return result, nil
}

func moduleResource(source option.ModuleOptions, name string) (remote, encoded string, err error) {
	if name == "" || strings.ContainsAny(name, "\r\n\x00") {
		return "", "", fmt.Errorf("invalid module resource path")
	}
	ref, err := url.Parse(name)
	if err != nil {
		return "", "", fmt.Errorf("invalid module resource path")
	}
	if source.URL != "" {
		base, err := url.Parse(source.URL)
		if err != nil || base.Hostname() == "" || base.Scheme != "https" && base.Scheme != "http" || base.User != nil {
			return "", "", fmt.Errorf("invalid module URL")
		}
		ref = base.ResolveReference(ref)
	}
	if (ref.Scheme == "http" || ref.Scheme == "https") && ref.Hostname() != "" && ref.User == nil {
		return ref.String(), "", nil
	}
	if source.URL != "" || ref.Scheme != "" || ref.Host != "" || ref.RawQuery != "" || ref.Fragment != "" {
		return "", "", fmt.Errorf("missing module attachment or unsupported URL: %s", name)
	}
	// Android supplies attachment names without a leading "./". Strip only
	// those prefixes so a path containing parent segments is still rejected.
	for strings.HasPrefix(name, "./") {
		name = name[2:]
	}
	if strings.Contains(name, `\`) || path.IsAbs(name) || path.Clean(name) != name || name == "." || name == ".." || strings.HasPrefix(name, "../") {
		return "", "", fmt.Errorf("invalid module resource path")
	}
	data, ok := source.Attachments[name]
	if !ok {
		return "", "", fmt.Errorf("missing module attachment or unsupported URL: %s", name)
	}
	if len(data) > base64.StdEncoding.EncodedLen(moduleTextLimit) {
		return "", "", fmt.Errorf("module attachment exceeds %d bytes", moduleTextLimit)
	}
	raw, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return "", "", fmt.Errorf("invalid base64 module attachment: %s", name)
	}
	if len(raw) > moduleTextLimit {
		return "", "", fmt.Errorf("module attachment exceeds %d bytes", moduleTextLimit)
	}
	return "", data, nil
}

func readModule(source option.ModuleOptions) moduleDescription {
	return readModuleContext(baseContext(nil), source)
}

func newSurgeModule(source option.ModuleOptions, sets map[string]*moduleInlineSet) *surgeModule {
	return &surgeModule{
		source: source,
		moduleDescription: moduleDescription{
			Name: source.Name, Lines: map[string][]moduleLine{}, values: map[string][]any{},
			Defaults: map[string]string{}, Arguments: map[string]string{},
		},
		inlineSets: sets,
	}
}

func readModuleContext(ctx context.Context, source option.ModuleOptions) moduleDescription {
	p := newSurgeModule(source, make(map[string]*moduleInlineSet))
	err := p.collect()
	if err == nil {
		err = p.parse(ctx)
	}
	if err != nil {
		// Keep parameter declarations so an incomplete module can be repaired
		// in the editor. Never expose or apply a partial set of rules or tasks.
		return moduleDescription{Name: p.Name, Description: p.Description, Supported: p.Supported,
			Defaults: p.Defaults, Arguments: p.Arguments, Lines: map[string][]moduleLine{},
			Error: err.Error(), invalid: err}
	}
	return p.moduleDescription
}

func moduleStorageNamespace(id string) string {
	hash := sha256.Sum256([]byte(id))
	return fmt.Sprintf("mod_%x", hash[:8])
}

func moduleGroupKeys(section string) []string {
	switch section {
	case "dns":
		return []string{"servers", "rules"}
	case "route":
		return []string{"rule_set", "rules"}
	case "scripts":
		return []string{"http", "stream", "cron", "event", "generic"}
	default:
		return []string{"url_rewrite", "header_rewrite", "body_rewrite", "map_local", "map_remote"}
	}
}

func moduleChild(parent moduleObject, key string) moduleObject {
	child, _ := parent[key].(moduleObject)
	if child == nil {
		child = moduleObject{}
		parent[key] = child
	}
	return child
}

func DescribeModule(moduleJSON string) (string, error) {
	value, err := decodeModuleJSON([]byte(moduleJSON))
	if err != nil {
		return "", err
	}
	if _, ok := value.(moduleObject); !ok {
		return "", fmt.Errorf("module storage must be an object")
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	var source option.ModuleOptions
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&source); err != nil {
		return "", err
	}
	data, err := json.Marshal(readModule(source))
	return string(data), err
}

func DescribeProfileModule(content, id string) (string, error) {
	ctx := baseContext(nil)
	stored, err := parseConfig(ctx, content)
	if err != nil {
		return "", err
	}
	offsets := map[string]int{"cron": 0, "event": 0, "generic": 0}
	if stored.Experimental != nil {
		if base := stored.Experimental.Scripts; base != nil {
			offsets["cron"], offsets["event"], offsets["generic"] = len(base.Cron), len(base.Event), len(base.Generic)
		}
		for _, source := range stored.Experimental.Modules {
			if source.ID != id && !source.Enabled {
				continue
			}
			parsed := readModuleContext(ctx, source)
			if source.ID == id {
				parsed.offsetTasks(offsets)
				data, err := json.Marshal(parsed)
				return string(data), err
			}
			if parsed.invalid != nil {
				return "", fmt.Errorf("module %q: %w", source.ID, parsed.invalid)
			}
			for kind := range offsets {
				offsets[kind] += len(parsed.values["scripts."+kind])
			}
		}
	}
	return "", fmt.Errorf("module not found")
}

func (description *moduleDescription) offsetTasks(offsets map[string]int) {
	for index, line := range description.Lines["script"] {
		description.Lines["script"][index].Index += offsets[line.Kind]
	}
	for index := range description.Panels {
		if description.Panels[index].Index >= 0 {
			description.Panels[index].Index += offsets["generic"]
		}
	}
}

func effectiveModuleConfig(ctx context.Context, content string) (string, error) {
	return expandModuleConfig(ctx, content, nil)
}

func expandModuleConfig(ctx context.Context, content string, panels *[]modulePanel) (string, error) {
	if !strings.Contains(content, "modules") && !strings.Contains(content, `\u`) {
		return content, nil
	}
	stored, err := parseConfig(ctx, content)
	if err != nil {
		return "", err
	}
	if stored.Experimental == nil || len(stored.Experimental.Modules) == 0 {
		return content, nil
	}
	modules := stored.Experimental.Modules
	stored.Experimental.Modules = nil
	data, err := stored.MarshalJSONContext(ctx)
	if err != nil {
		return "", err
	}
	value, err := decodeModuleJSON(data)
	if err != nil {
		return "", err
	}
	root := value.(moduleObject)
	experimental := moduleChild(root, "experimental")
	groups := map[string][]any{}
	var edits []moduleHostEdit
	var needsDirect bool
	ids := map[string]bool{}
	genericOffset := 0
	if stored.Experimental.Scripts != nil {
		genericOffset = len(stored.Experimental.Scripts.Generic)
	}
	// Collect named inline sets across all enabled sources before resolving
	// any references, even when the defining module comes later in the list.
	sets := profileInlineSets(root)
	bootstrap := moduleDNSBootstrap(stored)
	var pending []*surgeModule
	for _, source := range modules {
		if source.ID == "" || ids[source.ID] {
			return "", fmt.Errorf("each module must have a unique non-empty id")
		}
		ids[source.ID] = true
		if !source.Enabled {
			continue
		}
		parsed := newSurgeModule(source, sets)
		parsed.profile = true
		parsed.dnsBootstrap = bootstrap
		if err := parsed.collect(); err != nil {
			return "", fmt.Errorf("module %q: %w", source.ID, err)
		}
		pending = append(pending, parsed)
	}
	for _, parsed := range pending {
		if err := parsed.parse(ctx); err != nil {
			return "", fmt.Errorf("module %q: %w", parsed.source.ID, err)
		}
		edits = append(edits, parsed.hostEdits...)
		needsDirect = needsDirect || parsed.direct
		if panels != nil {
			parsed.offsetTasks(map[string]int{"generic": genericOffset})
			*panels = append(*panels, parsed.Panels...)
		}
		genericOffset += len(parsed.values["scripts.generic"])
		for key, values := range parsed.values {
			groups[key] = append(groups[key], values...)
		}
	}
	if needsDirect {
		outbounds, _ := root["outbounds"].([]any)
		found := false
		for _, item := range outbounds {
			outbound, _ := item.(moduleObject)
			if outbound["tag"] == "DIRECT" {
				if outbound["type"] != "direct" {
					return "", fmt.Errorf("module DIRECT policy conflicts with a non-direct outbound")
				}
				found = true
				break
			}
		}
		if !found {
			root["outbounds"] = append(outbounds, moduleObject{"type": "direct", "tag": "DIRECT"})
		}
	}
	for _, section := range []string{"dns", "route", "http_rewrite", "scripts"} {
		for _, key := range moduleGroupKeys(section) {
			values := groups[section+"."+key]
			if len(values) == 0 {
				continue
			}
			parent := root
			if section == "http_rewrite" || section == "scripts" {
				parent = experimental
			}
			parent = moduleChild(parent, section)
			existing, _ := parent[key].([]any)
			switch {
			case section == "route" && key == "rules":
				// Keep the profile's initial packet inspection and DNS interception.
				at := 0
				for at < len(existing) {
					rule, _ := existing[at].(moduleObject)
					if rule["action"] != "sniff" && rule["action"] != "hijack-dns" {
						break
					}
					at++
				}
				parent[key] = append(existing[:at:at], append(values, existing[at:]...)...)
			case section == "dns" && key == "servers":
				if len(existing) == 0 {
					// A module-specific resolver must not become the implicit default.
					existing = []any{moduleObject{"type": "local"}}
				}
				parent[key] = append(existing, values...)
			case section == "route" && key == "rule_set", section == "scripts" && key != "http" && key != "stream":
				parent[key] = append(existing, values...)
			default:
				parent[key] = append(values, existing...)
			}
		}
	}
	if len(edits) != 0 {
		mitm := moduleChild(experimental, "mitm")
		existing, _ := mitm["hosts"].([]any)
		mitm["hosts"] = applyModuleHosts(existing, edits)
	}
	data, err = json.Marshal(root)
	if err != nil {
		return "", err
	}
	// The caller still performs CheckConfig/box.New to validate references and
	// initialize the complete profile. Expansion itself never runs modules.
	return string(data), nil
}
