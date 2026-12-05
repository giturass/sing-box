package libbox

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/experimental/httpdebug"
)

type uiScriptPlatformInfoTest string

func (p uiScriptPlatformInfoTest) ReadScriptPlatformInfo() string { return string(p) }

func TestUIProcessingScriptPlatformInfoUsesHostObservations(t *testing.T) {
	value := readUIScriptPlatformInfo(uiScriptPlatformInfoTest(`{"environment":{"system":"Android","language":"zh-CN","device-model":"device"},"cellular-data":{"carrier":"carrier","radio":"NR"}}`))
	if value.Environment["system"] != "Android" || value.Environment["language"] != "zh-CN" || value.CellularData["carrier"] != "carrier" || value.CellularData["radio"] != "NR" {
		t.Fatal(value)
	}
	for _, raw := range []string{"", `{`, `{"environment":{"language":false}}`, `{}`} {
		value = readUIScriptPlatformInfo(uiScriptPlatformInfoTest(raw))
		if len(value.Environment) != 0 || len(value.CellularData) != 0 || value.CellularData == nil {
			t.Fatal("unavailable platform data was fabricated", value)
		}
	}
}

func TestUIProcessingScriptStorageBindingsRejectActiveClearAndPreservePending(t *testing.T) {
	const childEnvironment = "BBOX_UI_SCRIPT_STORAGE_TEST_CHILD"
	if os.Getenv(childEnvironment) != "1" {
		// StopService leaves the process-wide store bound to its first directory.
		// Run this real binding fixture separately from other processing tests.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestUIProcessingScriptStorageBindingsRejectActiveClearAndPreservePending$", "-test.count=1", "-test.timeout=25s")
		command.Env = append(os.Environ(), childEnvironment+"=1")
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated script storage binding regression failed: %v\n%s", err, output)
		}
		return
	}

	t.Cleanup(httpdebug.StopService)
	directory := t.TempDir()
	prepared, err := httpdebug.PrepareProcessing(directory, nil, nil, &httpdebug.ScriptsConfig{Enabled: true, Generic: []httpdebug.GenericScript{{Source: `$persistentStore.write('kept','key');$done();`}}}, "", nil, "UTC")
	if err != nil {
		t.Fatal(err)
	}
	httpdebug.ActivateProcessing(prepared, nil, nil, "")
	task, err := prepared.RunScript(t.Context(), "generic", 0)
	if err != nil {
		t.Fatal(err)
	}
	if result := task.Wait(); result.Error != "" {
		t.Fatal(result)
	}
	if err := ClearUIScriptStorage(directory, ""); err == nil {
		t.Fatal("binding cleared running storage")
	}
	httpdebug.StopService()
	text, err := GetUIScriptStorage(directory)
	if err != nil || !json.Valid([]byte(text)) || !strings.Contains(text, "kept") {
		t.Fatal(text, err)
	}
	pending := filepath.Join(directory, "script-storage", ".pending")
	if err := os.WriteFile(pending, []byte("incomplete write"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ClearUIScriptStorage(directory, ""); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(pending); err != nil || string(data) != "incomplete write" {
		t.Fatal("binding removed pending atomic file", err)
	}
	text, err = GetUIScriptStorage(directory)
	if err != nil || strings.Contains(text, "kept") {
		t.Fatal(text, err)
	}
}
