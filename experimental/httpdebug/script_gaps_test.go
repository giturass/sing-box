package httpdebug

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dop251/goja"
)

func TestScriptHTTPCallbackBodiesRemainAccountedAcrossTimers(t *testing.T) {
	for _, ending := range []string{"done", "error", "cancel"} {
		t.Run(ending, func(t *testing.T) {
			baseline := processingBodies.used.Load()
			payload := strings.Repeat("x", 4096)
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, payload) }))
			defer origin.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			endingJS := `$done()`
			if ending == "error" {
				endingJS = `throw Error('expected final error')`
			}
			if ending == "cancel" {
				endingJS = `cancelInvocation()`
			}
			source := `let retained=[]; function get(){ $httpClient.get({url:'http://callback.test/', 'binary-mode':true},(e,r,b)=>{
    if(e)throw Error(e); retained.push(b); setTimeout(()=>{ if(retained.some(v=>v.length!==4096||v[0]!==120))throw Error('lost array');
    checkReserved(retained.length); if(retained.length<2)get(); else { ` + endingJS + `; } },1);
   }); } get();`
			program, err := goja.Compile("callback.js", source, true)
			if err != nil {
				t.Fatal(err)
			}
			cleanup := func() {}
			checks := 0
			err = executeScript(ctx, program, "callback", "generic", -1, "", false, func(vm *goja.Runtime, ctx context.Context) {
				_ = vm.Set("checkReserved", func(count int) {
					checks++
					if reserved := processingBodies.used.Load() - baseline; reserved < int64(count*len(payload)) {
						t.Errorf("retained callback arrays lost accounting: %d bytes for %d arrays", reserved, count)
					}
				})
				_ = vm.Set("cancelInvocation", cancel)
				cleanup = installScriptHTTP(vm, ctx, func(ctx context.Context, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
				}, nil, 0, scriptHTTPPolicy{unrestricted: true})
			}, func(*goja.Runtime, goja.Value) error { return nil })
			cleanup()
			if checks != 2 {
				t.Fatalf("retention checks=%d: %v", checks, err)
			}
			if ending == "done" && err != nil || ending != "done" && err == nil {
				t.Fatalf("unexpected termination: %v", err)
			}
			if processingBodies.used.Load() != baseline {
				t.Fatal("callback leases survived invocation cleanup")
			}
		})
	}
}

func TestScriptHTTPDiscardedCallbacksReleaseBothLeases(t *testing.T) {
	for _, closed := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		loop := installScriptTimers(goja.New(), ctx)
		if closed {
			loop.releaseEvents()
		} else {
			cancel()
		}
		budget := bodyBudget{}
		worker, body := budget.acquire(10), budget.acquire(20)
		loop.enqueue(scriptHTTPEvent{call: func() error { t.Fatal("discarded callback ran"); return nil }, release: worker.release, bodyLease: body})
		loop.releaseEvents()
		cancel()
		if budget.used.Load() != 0 {
			t.Fatal("discarded callback retained a lease")
		}
	}
}

func TestScriptStorageOverflowLiteralKeepsCommentStableIdentity(t *testing.T) {
	for _, number := range []string{"1e999", "-1e999", "0x" + strings.Repeat("f", 300)} {
		source := `const value=` + number + `; $done();`
		edited := `// comment` + "\n" + `const value = ` + number + `; /* explanation */ $done();`
		key := scriptDefaultStorageKey(source, "", "", nil, "stable")
		if key == scriptDefaultStorageKey(source, "", "", nil) {
			t.Fatal("valid overflow AST fell back to raw source")
		}
		if key != scriptDefaultStorageKey(edited, "", "", nil, "stable") {
			t.Fatal("comments changed overflow literal identity", number)
		}
	}
}

func TestScriptNetworkTransitionSnapshotsAreIndependent(t *testing.T) {
	var networkMu sync.Mutex
	current := map[string]any{"dns": []string{"old"}, "wifi": map[string]any{"ssid": "before"}, "cellular-data": map[string]string{"carrier": "carrier", "radio": "LTE"}}
	read := func() map[string]any { networkMu.Lock(); defer networkMu.Unlock(); return cloneScriptNetwork(current) }
	output := make(chan string, 4)
	config := map[string]any{"event": []any{map[string]any{"event": "network-changed", "source": `$notification.post(JSON.stringify($event.data),'',''); $event.data.after.dns[0]='mutated'; $network.wifi.ssid='mutated'; $done();`}}}
	raw, _ := json.Marshal(config)
	runner := newScriptTaskRunner(t.Context(), scriptProgram(t, string(raw)), scriptEnvironment{network: read, notify: func(n ScriptNotification) error { output <- n.Title; return nil }})
	defer runner.Close()
	run := func(name string) map[string]any {
		t.Helper()
		networkMu.Lock()
		current["dns"] = []string{name}
		current["wifi"] = map[string]any{"ssid": name}
		networkMu.Unlock()
		if err := runner.notify(ScriptEventNetworkChanged); err != nil {
			t.Fatal(err)
		}
		var raw string
		select {
		case raw = <-output:
		case <-time.After(3 * time.Second):
			t.Fatal("event data not delivered")
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			runner.mu.Lock()
			busy := len(runner.running) != 0
			runner.mu.Unlock()
			if !busy {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("event never finished")
			}
			time.Sleep(time.Millisecond)
		}
		var data map[string]any
		if err := json.Unmarshal([]byte(raw), &data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	first := run("next")
	second := run("last")
	dns := func(value any) string { return value.(map[string]any)["dns"].([]any)[0].(string) }
	if dns(first["before"]) != "old" || dns(first["after"]) != "next" || first["dns"].([]any)[0] != "next" || dns(second["before"]) != "next" || dns(second["after"]) != "last" {
		t.Fatal(first, second)
	}
	if second["before"].(map[string]any)["wifi"].(map[string]any)["ssid"] != "next" {
		t.Fatal("JS mutated saved transition history")
	}
}

func TestScriptPlatformEnvironmentAndAllNotificationOptions(t *testing.T) {
	vm := goja.New()
	var got []ScriptNotification
	installScriptPlatform(vm, t.Context(), scriptEnvironment{
		platformInfo: func() map[string]string {
			return map[string]string{"system": "Android", "language": "zh-CN", "device-model": "model", "surge-version": "forged"}
		},
		network: func() map[string]any {
			return map[string]any{"cellular-data": map[string]string{"carrier": "carrier", "radio": "NR"}}
		},
		notify: func(n ScriptNotification) error { got = append(got, n); return nil },
	})
	if _, err := vm.RunString(`if($environment.system!=='Android'||$environment.language!=='zh-CN'||$environment['device-model']!=='model'||$environment['surge-version']!=='B-box'||$network['cellular-data'].radio!=='NR')throw Error('platform fields');
 $notification.post('one'); $notification.post('two','','',{url:'https://example.test/'}); $notification.post('three','','',{action:'clipboard',text:'copy',sound:false,'auto-dismiss':true});`); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || !got[0].Sound || got[0].AutoDismiss || got[1].Action != "open-url" || got[2].ClipboardText != "copy" || got[2].Sound || !got[2].AutoDismiss {
		t.Fatal(got)
	}
	png := notificationTestPNG(t)
	encoded := base64.StdEncoding.EncodeToString(png)
	if _, err := vm.RunString(fmt.Sprintf(`$notification.post('image','','',{'media-base64':%q,'media-base64-mime':'image/png'})`, encoded)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[3].MediaData, png) || got[3].MediaMIME != "image/png" {
		t.Fatal("base64 media changed")
	}
	for _, options := range []string{
		`{action:'clipboard'}`, `{text:'copy'}`, `{action:'clipboard',text:'copy',url:'https://example.test/'}`, `{action:'open-url'}`, `{url:'file:///secret'}`, `{url:'https://user:pass@example.test/'}`, `{'media-url':'ftp://example.test/'}`, `{sound:'yes'}`, `{'auto-dismiss':1}`, `{'media-base64':'AAAA'}`, `{'media-base64':'AAAA','media-base64-mime':'image/png'}`, `{'media-base64':'','media-base64-mime':'image/png'}`, `{unknown:true}`,
		fmt.Sprintf(`{'media-base64':%q,'media-base64-mime':'image/jpeg'}`, encoded),
		fmt.Sprintf(`{'media-base64':%q,'media-base64-mime':'image/png','media-url':'https://example.test/'}`, encoded),
		`{text:'x'.repeat(65537),action:'clipboard'}`,
	} {
		if _, err := vm.RunString(`$notification.post('bad','','',` + options + `)`); err == nil {
			t.Error("invalid notification accepted", options)
		}
	}
	if _, err := vm.RunString(`$notification.post('x'.repeat(65536),'x','')`); err == nil {
		t.Error("oversized title/body accepted")
	}
	_ = vm.Set("oversizedMedia", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("x"), scriptNotificationMediaLimit+1)))
	if _, err := vm.RunString(`$notification.post('large','','',{'media-base64':oversizedMedia,'media-base64-mime':'image/png'})`); err == nil {
		t.Error("oversized base64 media accepted")
	}
	if len(got) != 4 {
		t.Fatal("invalid notifications reached platform", len(got))
	}
}

func notificationTestPNG(t *testing.T) []byte {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := png.Decode(bytes.NewReader(data)); err != nil {
		t.Fatal("notification fixture is not a complete valid PNG", err)
	}
	return data
}

func TestScriptNotificationMediaUsesRouteLimitsAndCancellation(t *testing.T) {
	png := notificationTestPNG(t)
	var requests atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch {
		case strings.HasPrefix(r.URL.Path, "/redirect"):
			http.Redirect(w, r, r.URL.Path+"x", 302)
		case r.URL.Path == "/large":
			w.Write(bytes.Repeat([]byte("x"), scriptNotificationMediaLimit+1))
		case r.URL.Path == "/status":
			http.Error(w, "no", http.StatusForbidden)
		default:
			w.Write(png)
		}
	}))
	defer origin.Close()
	environment := routedTestEnvironment(origin)
	for _, path := range []string{"/image", "/redirect", "/large", "/status"} {
		baseline := processingBodies.used.Load()
		lease := reserveBodyWork(0)
		data, kind, err := fetchScriptNotificationMedia(t.Context(), environment, "http://media.test"+path, scriptHTTPPolicy{unrestricted: true}, lease)
		lease.release()
		if path == "/image" {
			if err != nil || kind != "image/png" || !bytes.Equal(data, png) {
				t.Fatal(data, kind, err)
			}
		} else if err == nil {
			t.Fatal("invalid media succeeded", path)
		}
		if processingBodies.used.Load() != baseline {
			t.Fatal("media fetch leaked body reservation")
		}
	}
	if requests.Load() != 13 {
		t.Fatal("redirect chain not bounded", requests.Load())
	}
	limitedLease := reserveBodyWork(0)
	_, _, limitedErr := fetchScriptNotificationMedia(t.Context(), environment, "http://media.test/image", scriptHTTPPolicy{unrestricted: true, maxBodyBytes: int64(len(png) - 1)}, limitedLease)
	limitedLease.release()
	if limitedErr == nil {
		t.Fatal("media ignored the script's smaller configured HTTP body limit")
	}
	lease := reserveBodyWork(0)
	defer lease.release()
	before := requests.Load()
	if _, _, err := fetchScriptNotificationMedia(t.Context(), environment, "http://media.test/image", scriptHTTPPolicy{}, lease); err == nil || requests.Load() != before {
		t.Fatal("media bypassed allowed origins", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, _, err := fetchScriptNotificationMedia(ctx, scriptEnvironment{dial: func(ctx context.Context, _ string) (net.Conn, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		}}, "http://blocked.test/", scriptHTTPPolicy{unrestricted: true}, lease)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("media route did not start")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("media fetch outlived cancellation")
	}
}

func TestScriptResourceUniqueRedirectChainStops(t *testing.T) {
	var requests atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Redirect(w, r, r.URL.Path+"x", 302)
	}))
	defer origin.Close()
	resources := testProcessingResources(t, t.TempDir(), t.TempDir(), routedTestEnvironment(origin), nil)
	spec, err := compileProcessingResource("http://resource.test/chain", 0, true, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	_, lease, err := resources.get(t.Context(), spec)
	lease.release()
	if err == nil || !strings.Contains(err.Error(), "redirect limit") || requests.Load() != 10 {
		t.Fatal("resource redirect chain not bounded", requests.Load(), err)
	}
}

func TestScriptStorageClearRejectsActiveService(t *testing.T) {
	directory := isolateScriptService(t)
	prepared := prepareScriptService(t, directory, &ScriptsConfig{Enabled: true, Generic: []GenericScript{{Source: "$done()"}}})
	ActivateProcessing(prepared, nil, nil)
	if err := ClearScriptStorage(directory, ""); err == nil {
		t.Fatal("cleared storage of running service")
	}
	StopService()
	if err := ClearScriptStorage(directory, ""); err != nil {
		t.Fatal(err)
	}
}

func TestScriptDroppedWebSocketInvalidUTF8KeepsConnection(t *testing.T) {
	engine, _ := testEngine(t, Config{BodyLimit: -1})
	engine.scripts = scriptProgram(t, `{"stream":[{"type":"websocket","direction":"client","pattern":"^ws://example[.]test/socket$","source":"if($message.body==='drop')$done({drop:true,body:new Uint8Array([255]),inject:[{direction:'client',body:'kept-open',opcode:1}]});$done();"}]}`)
	client, server, done := webSocketTestSession(t, engine, "")
	written := make(chan error, 1)
	for _, payload := range []string{"drop", "after"} {
		go func() { written <- webSocketTestWrite(client, webSocketText, true, false, true, []byte(payload)) }()
		frame, data, err := webSocketTestRead(server, true, false)
		expected := payload
		if payload == "drop" {
			expected = "kept-open"
		}
		if err != nil || frame.opcode != webSocketText || string(data) != expected {
			t.Fatal("drop invalid UTF-8 closed or corrupted the stream", frame, string(data), err)
		}
		if err := <-written; err != nil {
			t.Fatal(err)
		}
	}
	finishWebSocketTestSession(t, client, server, done)
}

func TestScriptExternalBodyLimitsDoNotChangeStorageIdentity(t *testing.T) {
	resources := testProcessingResources(t, t.TempDir(), t.TempDir(), scriptEnvironment{}, nil)
	for _, path := range []string{"script.js", "https://example.test/script.js"} {
		small, err := compileProcessingResource(path, 1, true, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		large, err := compileProcessingResource(path, 999999, true, 0, true)
		if err != nil {
			t.Fatal(err)
		}
		if resources.key(small) != resources.key(large) {
			t.Fatal("script body limit/debug changed persisted identity")
		}
	}
}

func TestScriptPlatformEnvironmentReachesHTTPStreamAndTaskInvocations(t *testing.T) {
	check := `if($environment.system!=='Android'||$environment.language!=='zh-CN'||$network['cellular-data'].carrier!=='carrier')throw Error('missing platform context');$done();`
	environment := scriptEnvironment{platformInfo: func() map[string]string { return map[string]string{"system": "Android", "language": "zh-CN"} }, network: func() map[string]any {
		return map[string]any{"cellular-data": map[string]string{"carrier": "carrier", "radio": "NR"}}
	}}
	request, _ := http.NewRequest("GET", "http://example.test/", nil)
	if _, err := runHTTPScript(request, nil, httpAPIScript(t, HTTPScript{Source: check}), "platform", nil, environment, func(string) {}); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"stream": []any{map[string]any{"type": "tcp", "pattern": ".*", "source": check}}, "generic": []any{map[string]any{"source": check}}, "cron": []any{map[string]any{"cron": "* * * * *", "source": check}}, "event": []any{map[string]any{"event": "network-changed", "source": check}}})
	program := scriptProgram(t, string(raw))
	if _, err := runStreamScript(t.Context(), &program.stream[0], Metadata{}, "tcp", "client", 0, nil, environment); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"generic", "cron", "event"} {
		job := program.tasks[scriptTaskKey{kind, 0}]
		if result, err := runTaskScript(t.Context(), job, 0, environment, true); err != nil {
			t.Fatal(kind, result, err)
		}
	}
}
