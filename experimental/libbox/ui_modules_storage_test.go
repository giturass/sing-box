package libbox

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
)

func TestUIProcessingModuleScriptsPersistWithIsolatedNamespaces(t *testing.T) {
	const childEnvironment = "BBOX_UI_MODULE_STORAGE_TEST_CHILD"
	if os.Getenv(childEnvironment) != "1" {
		// A process keeps its first capture/script store directory after stopping.
		// This fixture starts a real daemon without sharing another test's store.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestUIProcessingModuleScriptsPersistWithIsolatedNamespaces$", "-test.count=1", "-test.timeout=25s")
		command.Env = append(os.Environ(), childEnvironment+"=1")
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated module storage binding regression failed: %v\n%s", err, output)
		}
		return
	}

	writer := func(name, namespace, value string) moduleObject {
		return moduleObject{"name": name, "storage_namespace": namespace, "source": fmt.Sprintf(`const previous=$persistentStore.read('same-key'); if(!$persistentStore.write(%q,'same-key'))throw Error('write failed');$done(previous);`, value)}
	}
	namespaces := []string{"", "shared", "other"}
	modules := make([]option.ModuleOptions, 0, 2)
	for _, id := range []string{"first", "second"} {
		var scripts, panels []any
		for index, namespace := range namespaces {
			readerName := fmt.Sprintf("reader-%d", index)
			scripts = append(scripts, writer(fmt.Sprintf("writer-%d", index), namespace, id+"/"+namespace),
				moduleObject{"name": readerName, "storage_namespace": namespace, "source": `$done($persistentStore.read('same-key'));`})
			panels = append(panels, moduleObject{"name": readerName, "script": readerName})
		}
		modules = append(modules, nativeModuleTestSource(t, id, moduleObject{
			"scripts": moduleObject{"generic": scripts}, "panels": panels,
		}))
	}
	profile := nativeModuleTestJSON(t, moduleObject{
		"outbounds": []any{moduleObject{"type": "direct", "tag": "direct"}},
		"experimental": moduleObject{
			"modules": modules,
			"scripts": moduleObject{"enabled": true, "generic": []any{
				writer("base-default", "", "base-default"), writer("base-shared", "shared", "base-shared"),
			}},
		},
	})
	if err := CheckConfig(profile); err != nil {
		t.Fatal(err)
	}
	server := uiProcessingTaskTestServer(t)
	if err := server.StartOrReloadService(profile, &OverrideOptions{ProcessingDirectory: t.TempDir(), ScriptTimezone: "UTC"}); err != nil {
		t.Fatal(err)
	}
	result := func(task *UIScriptTask, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer task.Close()
		value, failure := uiProcessingTaskTestOutput(t, task)
		if failure != "" {
			t.Fatal(failure)
		}
		return value
	}
	for _, index := range []int32{0, 1} {
		if previous := result(server.NewUIScriptTask("generic", index)); previous != "null" {
			t.Fatal("base namespaces overlapped before module execution", previous)
		}
	}
	descriptions := make(map[string]moduleDescription)
	for _, module := range modules {
		raw, err := DescribeProfileModule(profile, module.ID)
		var description moduleDescription
		if err != nil || json.Unmarshal([]byte(raw), &description) != nil || description.Error != "" || len(description.Lines["script"]) != 2*len(namespaces) || len(description.Panels) != len(namespaces) {
			t.Fatal("module task indices unavailable", raw, err)
		}
		descriptions[module.ID] = description
		for index := range namespaces {
			writerIndex := description.Lines["script"][2*index].Index
			if previous := result(server.NewUIScriptTask("generic", int32(writerIndex))); previous != "null" {
				t.Fatalf("%s namespace %q saw another namespace's stored key: %s", module.ID, namespaces[index], previous)
			}
		}
	}
	// Read after every module has written the same key, using separate scripts
	// through the actual panel binding. Writes must share only their own namespace.
	for _, module := range modules {
		for index, panel := range descriptions[module.ID].Panels {
			value := result(server.NewUIModulePanelTask(module.ID, panel.Name, int32(panel.Index), false))
			expected, _ := json.Marshal(module.ID + "/" + namespaces[index])
			if value != string(expected) {
				t.Fatalf("%s namespace %q read %s, want %s", module.ID, namespaces[index], value, expected)
			}
		}
	}
}
