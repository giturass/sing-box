package libbox

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

type modulePanel struct {
	ModuleID       string `json:"moduleId"`
	Name           string `json:"name"`
	Title          string `json:"title,omitempty"`
	Content        string `json:"content,omitempty"`
	Style          string `json:"style,omitempty"`
	Script         string `json:"script,omitempty"`
	Index          int    `json:"index"`
	Disabled       bool   `json:"disabled,omitempty"`
	UpdateInterval int32  `json:"updateInterval,omitempty"`
}

func (p *surgeModule) parsePanel(line string) error {
	name, fields, found := strings.Cut(line, "=")
	name = strings.TrimSpace(name)
	if !found || name == "" {
		return fmt.Errorf("expected a panel name and parameters")
	}
	params, err := moduleParams(fields)
	if err != nil {
		return err
	}
	panel := modulePanel{ModuleID: p.source.ID, Name: name, Index: -1}
	for key, value := range params {
		switch key {
		case "title":
			panel.Title = strings.ReplaceAll(value, `\n`, "\n")
		case "content":
			panel.Content = strings.ReplaceAll(value, `\n`, "\n")
		case "style":
			switch value {
			case "good", "info", "alert", "error":
				panel.Style = value
			default:
				return fmt.Errorf("invalid panel style %q", value)
			}
		case "script-name":
			panel.Script = value
		case "update-interval":
			seconds, err := strconv.ParseInt(value, 10, 32)
			if err != nil || seconds < 0 {
				return fmt.Errorf("invalid panel update-interval")
			}
			panel.UpdateInterval = int32(seconds)
		case "icon", "icon-color":
			// SF Symbols have no equivalent on Android. Keep them in the source.
		default:
			return fmt.Errorf("unsupported panel option %q", key)
		}
	}
	if panel.Title == "" && panel.Content == "" && panel.Script == "" {
		return fmt.Errorf("panel needs a title, content or generic script")
	}
	if panel.Script == "" && panel.UpdateInterval > 0 {
		return fmt.Errorf("panel update-interval requires a generic script")
	}
	p.Lines["panel"] = append(p.Lines["panel"], moduleLine{Text: line, number: p.current.number})
	p.Panels = append(p.Panels, panel)
	return nil
}

// A panel may precede its script, but never binds to a task in another module.
func (p *surgeModule) bindPanels() error {
	indices := map[string]int{}
	for index, value := range p.values["scripts.generic"] {
		name := value.(moduleObject)["name"].(string)
		if _, exists := indices[name]; exists {
			indices[name] = -1
		} else {
			indices[name] = index
		}
	}
	seen := map[string]bool{}
	for i := range p.Panels {
		panel := &p.Panels[i]
		line := p.Lines["panel"][i].number
		if seen[panel.Name] {
			return fmt.Errorf("line %d: duplicate panel %q", line, panel.Name)
		}
		seen[panel.Name] = true
		if panel.Script == "" {
			continue
		}
		index, found := indices[panel.Script]
		if !found || index < 0 {
			return fmt.Errorf("line %d: missing or ambiguous generic panel script %q", line, panel.Script)
		}
		panel.Index = index
		entry := p.values["scripts.generic"][index].(moduleObject)
		panel.Disabled, _ = entry["disabled"].(bool)
	}
	return nil
}

func DescribeProfileModulePanels(content string) (string, error) {
	panels := []modulePanel{}
	_, err := expandModuleConfig(baseContext(nil), content, &panels)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(panels)
	return string(data), err
}
