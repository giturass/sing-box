package libbox

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sagernet/sing-box/common/surgemodule"
	"github.com/sagernet/sing-box/experimental/httpdebug"
)

func moduleParams(line string) (map[string]string, error) {
	fields, err := surgemodule.SplitFields(line)
	if err != nil {
		return nil, err
	}
	values := make(map[string]string, len(fields))
	for _, field := range fields {
		key, value, found := strings.Cut(field, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		if !found || key == "" {
			return nil, fmt.Errorf("expected a key=value parameter")
		}
		if _, exists := values[key]; exists {
			return nil, fmt.Errorf("duplicate parameter %q", key)
		}
		values[key] = surgemodule.Unquote(value)
	}
	return values, nil
}

func moduleBool(value string) (bool, error) {
	switch strings.ToLower(value) {
	case "1", "true", "yes":
		return true, nil
	case "0", "false", "no":
		return false, nil
	default:
		return false, fmt.Errorf("expected true or false")
	}
}

// Charge repeated attachments and URL expansions before embedding them in
// effective options. A short line can otherwise repeat a large file or base URL.
func (p *surgeModule) resource(name string) (string, string, error) {
	if data, ok := p.source.Attachments[name]; ok && p.source.URL == "" && len(data) > base64.StdEncoding.EncodedLen(moduleTextLimit) {
		return "", "", fmt.Errorf("module attachment exceeds %d bytes", moduleTextLimit)
	}
	remote, encoded, err := moduleResource(p.source, name)
	if err != nil {
		return "", "", err
	}
	p.resourceBytes += len(remote) + len(encoded)
	if p.resourceBytes > 64<<20 {
		return "", "", fmt.Errorf("expanded module resources exceed 64 MiB")
	}
	return remote, encoded, nil
}

func (p *surgeModule) parseMapLocal(line string) error {
	// Decode with the same parser used for a standalone Map Local line.
	encoded, err := json.Marshal(line)
	if err != nil {
		return err
	}
	var rule httpdebug.MapLocal
	if err = json.Unmarshal(encoded, &rule); err != nil {
		return err
	}
	if rule.DataType == "file" {
		remote, data, err := p.resource(rule.Data)
		if err != nil {
			return err
		}
		if remote != "" {
			rule.Data = remote
		} else {
			rule.DataType, rule.Data = "base64", data
		}
	}
	// Serialize the resolved data instead of the original file reference.
	type resolvedMapLocal httpdebug.MapLocal
	p.record("http_rewrite", "map_local", resolvedMapLocal(rule))
	return nil
}

var namedModuleScript = regexp.MustCompile(`^[^=]+=[ \t]*[A-Za-z-]+[ \t]*=`)

// Surge also accepts the older "http-request <pattern> script-path=..." form.
func moduleScriptDeclaration(line string) (string, map[string]string, error) {
	first, rest, _ := strings.Cut(strings.ReplaceAll(line, "\t", " "), " ")
	rest = strings.TrimSpace(rest)
	kind := strings.ToLower(first)
	var field string
	switch kind {
	case "http-request", "http-response":
		field = "pattern"
	case "cron":
		field = "cronexp"
	case "event":
		field = "event-name"
	case "generic":
		field = "name"
	}
	// Script names may start with a legacy type, e.g. "Generic task = type=...".
	if field == "" || strings.HasPrefix(rest, "=") || namedModuleScript.MatchString(line) {
		name, params, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(name) == "" {
			return "", nil, fmt.Errorf("expected a script name and parameters")
		}
		values, err := moduleParams(params)
		return strings.TrimSpace(name), values, err
	}
	var value string
	if strings.HasPrefix(rest, `"`) {
		value, rest, _ = strings.Cut(rest[1:], `"`)
	} else {
		value, rest, _ = strings.Cut(rest, " ")
	}
	values, err := moduleParams(strings.TrimSpace(rest))
	if err != nil {
		return "", nil, err
	}
	if _, exists := values["type"]; exists {
		return "", nil, fmt.Errorf("duplicate script type")
	}
	if _, exists := values[field]; exists || value == "" {
		return "", nil, fmt.Errorf("invalid legacy script %s", field)
	}
	values["type"] = kind
	if field == "name" {
		return value, values, nil
	}
	values[field] = value
	ref, err := url.Parse(values["script-path"])
	if err != nil {
		return "", nil, fmt.Errorf("invalid script-path")
	}
	return path.Base(ref.Path), values, nil
}

func (p *surgeModule) parseScript(line string) error {
	name, params, err := moduleScriptDeclaration(line)
	if err != nil {
		return err
	}
	kind := strings.ToLower(params["type"])
	entry := moduleObject{"name": name, "storage_namespace": moduleStorageNamespace(p.source.ID)}
	switch kind {
	case "http-request", "http-response":
		if params["pattern"] == "" {
			return fmt.Errorf("HTTP scripts require a pattern")
		}
		entry["phase"] = strings.TrimPrefix(kind, "http-")
		kind = "http"
	case "tcp", "websocket":
		entry["type"], kind = kind, "stream"
	case "cron", "event", "generic":
	case "":
		kind = "generic"
	default:
		return fmt.Errorf("unsupported script type %q", kind)
	}
	remote, encoded, err := p.resource(params["script-path"])
	if err != nil {
		return err
	}
	if remote != "" {
		entry["script_path"] = remote
	} else {
		source, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || !utf8.Valid(source) {
			return fmt.Errorf("script attachment must be UTF-8")
		}
		entry["source"] = string(source)
	}
	for key, value := range params {
		switch key {
		case "type", "script-path":
			continue
		case "cronexp":
			entry["cron"] = value
		case "event-name":
			entry["event"] = value
		case "pattern", "argument", "timezone", "direction":
			entry[key] = value
		case "requires-body", "binary-body-mode", "full-header-mode", "debug", "disabled":
			flag, err := moduleBool(value)
			if err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			switch key {
			case "binary-body-mode":
				entry["binary_body"] = flag
			case "full-header-mode":
				entry["full_headers"] = flag
			default:
				entry[strings.ReplaceAll(key, "-", "_")] = flag
			}
		case "max-size":
			size, err := strconv.ParseInt(value, 10, 64)
			if err != nil || size < -1 {
				return fmt.Errorf("invalid script max-size")
			}
			entry["max_body_bytes"] = size
		case "timeout":
			if value == "-1" {
				entry["timeout_ms"] = -1
				continue
			}
			timeout, err := time.ParseDuration(value + "s")
			if err != nil || timeout < time.Millisecond || timeout%time.Millisecond != 0 || strings.Trim(value, "0123456789.") != "" {
				return fmt.Errorf("invalid script timeout in seconds")
			}
			entry["timeout_ms"] = timeout.Milliseconds()
		case "script-update-interval":
			seconds, err := strconv.ParseInt(value, 10, 64)
			if err != nil || seconds < 0 || seconds > int64((1<<63-1)/time.Second) {
				return fmt.Errorf("invalid script-update-interval")
			}
			entry["script_update_interval"] = seconds
		case "engine":
			if !strings.EqualFold(value, "auto") {
				return fmt.Errorf("unsupported script engine %q", value)
			}
		default:
			return fmt.Errorf("unsupported script option %q", key)
		}
	}
	p.add("scripts", kind, entry)
	return nil
}
