package httpdebug

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dop251/goja"
)

func TestScriptIdleUnlimitedInvocationReleasesTaskAdmission(t *testing.T) {
	program := scriptProgram(t, `{"generic":[{"source":"console.log('finished without done')","timeout_ms":-1}]}`)
	runner := newScriptTaskRunner(t.Context(), program, scriptEnvironment{})
	defer runner.Close()
	for range 2 {
		task, err := runner.runManual(t.Context(), "generic", 0)
		if err != nil {
			t.Fatal(err)
		}
		output := awaitScriptTask(t, task)
		if !strings.Contains(output.Error, "must call $done") {
			t.Fatalf("idle script result: %+v", output)
		}
	}
}

func TestScriptEmptyBodyDoneRetryAndCapturedStringify(t *testing.T) {
	for _, binaryBody := range []bool{false, true} {
		for _, phase := range []string{"request", "response"} {
			expression := `$` + phase + `.body === ''`
			if binaryBody {
				expression = `$` + phase + `.body instanceof Uint8Array && $` + phase + `.body.length === 0`
			}
			rule := httpAPIScript(t, HTTPScript{Phase: phase, RequiresBody: true, BinaryBody: binaryBody, Source: `JSON=null; console.log({ok:true}); if(!(` + expression + `)) throw Error('empty body missing'); try{$done({unknown:true})}catch(e){} $done();`})
			request, _ := http.NewRequest("POST", "http://test.invalid/", nil)
			var response *http.Response
			if phase == "response" {
				response = &http.Response{StatusCode: 200, Header: make(http.Header)}
			}
			if _, err := runHTTPScript(request, response, rule, "test", nil, scriptEnvironment{}, func(string) {}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestScriptHTTPPendingWorkerAndUniqueRedirectLimit(t *testing.T) {
	var calls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if strings.HasPrefix(r.URL.Path, "/redirect/") {
			http.Redirect(w, r, "/redirect/"+strings.TrimPrefix(r.URL.Path, "/redirect/")+"x", 302)
			return
		}
		io.WriteString(w, "ready")
	}))
	defer origin.Close()
	environment := scriptEnvironment{dial: func(ctx context.Context, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
	}}
	request, _ := http.NewRequest("GET", "http://test.invalid/", nil)
	rule := httpAPIScript(t, HTTPScript{TimeoutMS: -1, Source: `$httpClient.get('http://origin.invalid/',(e,r,b)=>{if(e||b!=='ready')throw Error(e||b);$done()})`})
	if _, err := runHTTPScript(request, nil, rule, "test", nil, environment, func(string) {}); err != nil {
		t.Fatal(err)
	}
	rule = httpAPIScript(t, HTTPScript{Source: `$httpClient.get('http://origin.invalid/redirect/x',(e)=>{if(!e||!e.includes('redirect limit'))throw Error('redirect was not bounded');$done()})`})
	if _, err := runHTTPScript(request, nil, rule, "test", nil, environment, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() > 11 {
		t.Fatal("unbounded redirect requests", calls.Load())
	}
	vm := goja.New()
	value, err := vm.RunString(`({url:'http://origin.invalid/',timeout:1e-20})`)
	if err != nil {
		t.Fatal(err)
	}
	options, err := parseScriptHTTPRequest(vm, nil, "get", value, 0, scriptHTTPPolicy{unrestricted: true})
	if err != nil || options.timeout != time.Nanosecond {
		t.Fatal("tiny timeout became unlimited", options.timeout, err)
	}
}

func TestScriptStorageJSONStableInlineIdentityAndLegacyMigration(t *testing.T) {
	s := testScriptStore(t)
	original := `const url='https://a.invalid/'; const re=/\/\//; $done();`
	modified := `// comment` + "\n" + `const url = 'https://a.invalid/'; /* comment */ const re = /\/\//; $done();`
	key := scriptDefaultStorageKey(original, "", "", nil, "stable")
	if key != scriptDefaultStorageKey(modified, "", "", nil, "stable") {
		t.Fatal("comments or whitespace changed inline storage identity")
	}
	if key == scriptDefaultStorageKey(`$done({url:'https://other.invalid/'})`, "", "", nil, "stable") {
		t.Fatal("unrelated inline scripts share storage")
	}
	legacy := scriptDefaultStorageKey(original, "", "", nil)
	storeScriptValue(t, s, "default", legacy, "old")
	value, found, err := s.readDefault(t.Context(), "default", key, legacy)
	if err != nil || !found || value != "old" {
		t.Fatal("legacy storage migration failed", value, found, err)
	}
	vm := goja.New()
	installScriptStorage(vm, t.Context(), s, "default", "test", key, legacy)
	_, err = vm.RunString(`JSON=null; if(!$persistentStore.write({a:[1,true]},'object'))throw Error('write'); if($persistentStore.read('object')!=='{"a":[1,true]}')throw Error('JSON serialization'); if(!$persistentStore.write(undefined,'object')||$persistentStore.read('object')!==null)throw Error('undefined deletion'); $persistentStore.write(null); if($persistentStore.read()!==null)throw Error('legacy resurrected');`)
	if err != nil {
		t.Fatal(err)
	}
}

func TestScriptStorageManagementPreservesHealthyDataAndPendingFile(t *testing.T) {
	directory := isolateScriptService(t)
	s, err := scriptStoreForUI(directory)
	if err != nil {
		t.Fatal(err)
	}
	storeScriptValue(t, s, "healthy", "key", "value")
	if err = os.WriteFile(filepath.Join(s.directory, "bad.json.corrupt-test"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(s.directory, scriptStorageTemporary), []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	snapshot, err := ScriptStorageSnapshot(directory)
	if err != nil || !json.Valid([]byte(snapshot)) || !strings.Contains(snapshot, "healthy") || !strings.Contains(snapshot, "bad.json.corrupt-test") {
		t.Fatal(snapshot, err)
	}
	if err = ClearScriptStorage(directory, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(s.directory, scriptStorageTemporary)); err != nil {
		t.Fatal("clear deleted pending write", err)
	}
	if len(s.namespaces) != 0 || s.totalBytes != 0 {
		t.Fatal("clear retained in-memory values")
	}
}

func TestScriptOutputAndInjectionBudgetAdmissions(t *testing.T) {
	vm := goja.New()
	value, err := vm.RunString(`({body:'replacement'})`)
	if err != nil {
		t.Fatal(err)
	}
	request, _ := http.NewRequest("POST", "http://test.invalid/", nil)
	budget := bodyBudget{limit: 12}
	lease := budget.acquire(4)
	defer lease.release()
	if _, err = decodeScriptResult(value, request, nil, HTTPScript{RequiresBody: true}, lease); err == nil {
		t.Fatal("replacement copied beyond combined input/output budget")
	}
	for _, source := range []string{`({inject:[{direction:'client',body:'123'},{direction:'client',body:'456'}]})`, `({inject:Array.from({length:5},()=>({direction:'client',body:''}))})`} {
		value, err = vm.RunString(source)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = decodeStreamResult(t.Context(), value, nil, "tcp", 0, 4); !errors.Is(err, errRewriteSize) {
			t.Fatal("aggregate injection limit was not enforced", err)
		}
	}
}

func TestGRPCDecompressionUsesSharedBodyBudget(t *testing.T) {
	encoded := encodedBody(t, []byte(strings.Repeat("x", 1024)), "gzip")
	wire := make([]byte, 5+len(encoded))
	wire[0] = 1
	binary.BigEndian.PutUint32(wire[1:5], uint32(len(encoded)))
	copy(wire[5:], encoded)
	budget := bodyBudget{limit: int64(len(wire)) + 64}
	lease := budget.acquire(int64(len(wire)))
	defer lease.release()
	_, err := inspectUnaryGRPC(wire, http.Header{"Grpc-Encoding": []string{"gzip"}}, false, 0, lease)
	if err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatal("gRPC decompression escaped body accounting", err)
	}
}

func TestScriptRefreshSkipsUnexpiredCacheDiskRead(t *testing.T) {
	resources := testProcessingResources(t, t.TempDir(), t.TempDir(), scriptEnvironment{}, nil)
	spec, err := compileProcessingResource("https://resource.invalid/script.js", 0, true, 86400, false)
	if err != nil {
		t.Fatal(err)
	}
	writeTestScriptCache(t, resources, spec, "$done()", time.Now())
	value, lease, err := resources.get(t.Context(), spec)
	if err != nil || value.program == nil {
		t.Fatal(err)
	}
	lease.release()
	path := filepath.Join(resources.directory, resources.key(spec)+".json")
	if err = os.WriteFile(path, []byte("now corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	lease = reserveBodyWork(0)
	defer lease.release()
	_, err = resources.load(t.Context(), spec, lease, true)
	if err != nil || lease.bytes != 0 {
		t.Fatal("unexpired refresh read or decoded disk cache", err, lease.bytes)
	}
}

func TestScriptsWithoutCronIgnoreUnavailableDeviceZone(t *testing.T) {
	directory := isolateScriptService(t)
	_, err := PrepareProcessing(directory, nil, nil, &ScriptsConfig{Enabled: true, Generic: []GenericScript{{Source: "$done()"}}}, "", nil, "device/nonstandard-zone")
	if err != nil {
		t.Fatal(err)
	}
}

func TestScriptPlatformNetworkAndNotification(t *testing.T) {
	vm := goja.New()
	var got ScriptNotification
	installScriptPlatform(vm, t.Context(), scriptEnvironment{network: func() map[string]any { return map[string]any{"dns": []string{"1.1.1.1"}} }, notify: func(value ScriptNotification) error { got = value; return nil }})
	if _, err := vm.RunString(`if($network.dns[0]!=='1.1.1.1')throw Error('network');$notification.post('title','subtitle','body',{url:'https://example.test/'});`); err != nil {
		t.Fatal(err)
	}
	if got.Title != "title" || got.URL != "https://example.test/" {
		t.Fatal(got)
	}
}

func TestCronClockRollbackRecomputesFutureRuns(t *testing.T) {
	program := scriptProgram(t, `{"cron":[{"cron":"* * * * *","source":"$done()"}]}`)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	runner := &cronRunner{ctx: t.Context(), program: program, next: []time.Time{now.Add(24 * time.Hour)}, lastWall: now.Add(23 * time.Hour)}
	runner.runDue(now)
	if !runner.next[0].Equal(now.Add(time.Minute)) {
		t.Fatal("wall clock rollback kept stale next-run time", runner.next[0])
	}
}

func TestCronDeviceTimezoneUpdatePreservesExplicitJobZone(t *testing.T) {
	directory := isolateScriptService(t)
	prepared := prepareScriptService(t, directory, &ScriptsConfig{Enabled: true, Cron: []CronScript{
		{Cron: "0 2 * * *", Source: "$done()"},
		{Cron: "0 2 * * *", Timezone: "UTC", Source: "$done()"},
	}})
	ActivateProcessing(prepared, nil, nil)
	if err := SetScriptTimeZone("Asia/Shanghai"); err != nil {
		t.Fatal(err)
	}
	runner := prepared.cron
	runner.mu.Lock()
	defer runner.mu.Unlock()
	now := time.Now()
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	for i, zone := range []*time.Location{shanghai, time.UTC} {
		schedule, err := compileCron("0 2 * * *", "", zone)
		if err != nil || !runner.next[i].Equal(schedule.Next(now)) {
			t.Fatal("wrong updated schedule", i, runner.next[i], err)
		}
	}
}
