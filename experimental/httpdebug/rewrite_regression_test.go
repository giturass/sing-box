package httpdebug

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/itchyny/gojq"
)

func TestRewriteIndependentComputationDeadlines(t *testing.T) {
	t.Run("backtracking", func(t *testing.T) {
		pattern, err := compileRewritePattern(`^(?=a)(a+)+$`)
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		_, err = pattern.match(strings.Repeat("a", 100)+"!", newRegexContext(context.Background()))
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > 5*time.Second {
			t.Fatalf("unbounded backtracking: %v", err)
		}
		if matched, err := pattern.match("aaaa", nil); err != nil || !matched {
			t.Fatalf("deadline poisoned shared regexp: %v", err)
		}
	})
	t.Run("jq", func(t *testing.T) {
		query, err := gojq.Parse(`until(false; .)`)
		if err != nil {
			t.Fatal(err)
		}
		code, err := gojq.Compile(query)
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		if _, err = rewriteJSONBody(context.Background(), code, []byte("0"), 0); err == nil || time.Since(started) > 5*time.Second {
			t.Fatalf("unbounded jq: %v", err)
		}
	})
}

func TestRewriteRegexExpansionPreservesResponse(t *testing.T) {
	program := rewriteProgram(t, `{"max_response_body_bytes":4,"body_rewrite":[{"pattern":".","phase":"response","regex":"a","replacement":"12345"}]}`)
	request, _ := http.NewRequest("GET", "http://example.test/", nil)
	headers := make(http.Header)
	headers.Set("ETag", "original")
	response := localRewriteResponse(request, 200, headers, []byte("abc"))
	defer func() { response.Body.Close() }()
	var notes []string
	if err := program.response(request, response, "test", request.URL.String(), func(note string) { notes = append(notes, note) }); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "abc" || response.Header.Get("ETag") != "original" || len(notes) != 1 || !strings.Contains(notes[0], "original body preserved") {
		t.Fatalf("response lost: %q headers=%v notes=%v err=%v", body, response.Header, notes, err)
	}
}

func TestRewriteHTTPChainsAndIndependentBodyLimits(t *testing.T) {
	for _, phase := range []string{"request", "response"} {
		t.Run(phase, func(t *testing.T) {
			program := rewriteProgram(t, `{"max_body_bytes":2,"body_rewrite":[{"pattern":".","phase":"`+phase+`","regex":"seed","replacement":"bad"}]}`)
			message := "$" + phase
			config := ScriptsConfig{HTTP: []HTTPScript{
				{RewriteMatch: RewriteMatch{Pattern: "."}, Phase: phase, RequiresBody: true, MaxBodyBytes: 3, Source: `$done({body:'bad'});`},
				{RewriteMatch: RewriteMatch{Pattern: "."}, Phase: phase, RequiresBody: true, MaxBodyBytes: 64, Source: `$done({body:` + message + `.body+'-one'});`},
				{RewriteMatch: RewriteMatch{Pattern: "."}, Phase: phase, RequiresBody: true, MaxBodyBytes: 64, Source: `$done({body:` + message + `.body+'-two'});`},
			}}
			encoded, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			program.scripts = scriptProgram(t, string(encoded))
			request, _ := http.NewRequest("POST", "http://example.test/", strings.NewReader("seed"))
			var body io.ReadCloser
			if phase == "request" {
				_, err = program.request(request, "test", request.URL.String(), func(string) {})
				body = request.Body
			} else {
				response := localRewriteResponse(request, 200, make(http.Header), []byte("seed"))
				err = program.response(request, response, "test", request.URL.String(), func(string) {})
				body = response.Body
			}
			defer body.Close()
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(body)
			if err != nil || string(got) != "seed-one-two" {
				t.Fatalf("chain did not observe prior body or independent limits: %q %v", got, err)
			}
		})
	}
}

func TestRewriteMixedLimitsAlsoBoundCompressedWire(t *testing.T) {
	for _, phase := range []string{"request", "response"} {
		t.Run(phase, func(t *testing.T) {
			var wire bytes.Buffer
			writer := gzip.NewWriter(&wire)
			_, _ = writer.Write([]byte("x"))
			_ = writer.Close()
			program := rewriteProgram(t, `{"max_body_bytes":2,"body_rewrite":[{"pattern":".","phase":"`+phase+`","regex":"x","replacement":"y"}]}`)
			message := "$" + phase
			encoded, _ := json.Marshal(ScriptsConfig{HTTP: []HTTPScript{
				{RewriteMatch: RewriteMatch{Pattern: "."}, Phase: phase, RequiresBody: true, MaxBodyBytes: 2, Source: `$done({body:'z'});`},
				{RewriteMatch: RewriteMatch{Pattern: "."}, Phase: phase, RequiresBody: true, MaxBodyBytes: 64, Source: `$done({body:` + message + `.body+'-ok'});`},
			}})
			program.scripts = scriptProgram(t, string(encoded))
			request, _ := http.NewRequest("POST", "http://example.test/", bytes.NewReader(wire.Bytes()))
			request.Header.Set("Content-Encoding", "gzip")
			var body io.ReadCloser
			var err error
			if phase == "request" {
				_, err = program.request(request, "test", request.URL.String(), func(string) {})
				body = request.Body
			} else {
				response := localRewriteResponse(request, 200, http.Header{"Content-Encoding": {"gzip"}}, wire.Bytes())
				err = program.response(request, response, "test", request.URL.String(), func(string) {})
				body = response.Body
			}
			defer body.Close()
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(body)
			if err != nil || string(got) != "x-ok" {
				t.Fatalf("wire limit was ignored: %q %v", got, err)
			}
		})
	}
}

func TestRewriteScriptURLUpdatesHostAndKeepsExplicitOverride(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		program := rewriteProgram(t, `{}`)
		source := `$done({url:'https://new.test:8443/path'` + map[bool]string{false: "", true: `,headers:{Host:'virtual.test'}`}[explicit] + `});`
		encoded, _ := json.Marshal(ScriptsConfig{HTTP: []HTTPScript{{RewriteMatch: RewriteMatch{Pattern: "."}, Phase: "request", Source: source}}})
		program.scripts = scriptProgram(t, string(encoded))
		request, _ := http.NewRequest("GET", "http://old.test/", nil)
		if _, err := program.request(request, "test", request.URL.String(), func(string) {}); err != nil {
			t.Fatal(err)
		}
		want := "new.test:8443"
		if explicit {
			want = "virtual.test"
		}
		if request.Host != want || request.URL.Host != "new.test:8443" {
			t.Fatalf("script changed URL without Host: %s %s", request.URL, request.Host)
		}
	}
}

func TestRewriteURLSkipContinuesAndSupportsWSS(t *testing.T) {
	for _, replacement := range []string{"https://{{{GATEWAY_ADDRESS}}}/", "https://$missing/"} {
		encoded, _ := json.Marshal(RewriteConfig{URLRewrite: []URLRewrite{
			{RewriteMatch: RewriteMatch{Pattern: "^.*$"}, Action: "302", Replacement: replacement},
			{RewriteMatch: RewriteMatch{Pattern: "^.*$"}, Action: "header", Replacement: "wss://new.test/socket"},
		}})
		program := rewriteProgram(t, string(encoded))
		request, _ := http.NewRequest("GET", "https://old.test/", nil)
		request.Header.Set("Upgrade", "websocket")
		if local, err := program.request(request, "test", request.URL.String(), func(string) {}); err != nil || local != nil {
			t.Fatalf("fallback rewrite failed: %v %v", local, err)
		}
		if request.URL.String() != "https://new.test/socket" || request.Host != "new.test" || request.Header.Get("Upgrade") != "websocket" {
			t.Fatalf("fallback WebSocket rewrite: %v", request)
		}
	}
}

func TestRewriteRejectsEmptyBodyPatternAndHostAndNotesOnlyChanges(t *testing.T) {
	for _, content := range []string{
		`{"body_rewrite":[{"pattern":".","phase":"response","replacement":"x"}]}`,
		`{"header_rewrite":[{"pattern":".","phase":"request","header":"Host","operation":"replace","value":""}]}`,
	} {
		var config RewriteConfig
		if json.Unmarshal([]byte(content), &config) == nil {
			t.Fatal("invalid rewrite admitted", content)
		}
	}
	program := rewriteProgram(t, `{"header_rewrite":[{"pattern":".","phase":"request","header":"X-Missing","operation":"delete"},{"pattern":".","phase":"request","header":"X-Test","operation":"replace","value":"same"}]}`)
	request, _ := http.NewRequest("GET", "http://example.test/", nil)
	request.Header.Set("X-Test", "same")
	program.connectionHost, program.connectionPort = "example.test", 80
	notes := 0
	if _, err := program.request(request, "test", request.URL.String(), func(string) { notes++ }); err != nil || notes != 0 || len(program.candidates) != 1 {
		t.Fatalf("no-op recorded or URL candidates duplicated: %d %v %v", notes, program.candidates, err)
	}
}

func TestRewriteLocalResponseCapturesUploadAndSkipsResponseRules(t *testing.T) {
	e, store := testEngine(t, Config{})
	e.rewrite = rewriteProgram(t, `{"enabled":true,"map_local":[{"pattern":".","data":"local"}],"body_rewrite":[{"pattern":".","phase":"response","regex":"local","replacement":"bad"}]}`).RewriteProgram
	e.scripts = scriptProgram(t, `{"enabled":true,"http":[{"pattern":".","phase":"response","requires_body":true,"source":"$done({body:'bad-script'});"}]}`)
	client := debugClient(t, e, "127.0.0.1:1")
	response, err := client.Post("http://example.test/mock", "text/plain", strings.NewReader("uploaded"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || string(body) != "local" {
		t.Fatalf("local response was rewritten: %q %v", body, err)
	}
	items := waitComplete(t, store, 1)
	detail, err := store.detailWithBodies(items[0].ID)
	if err != nil || string(detail.RequestBody) != "uploaded" || string(detail.ResponseBody) != "local" {
		t.Fatalf("local upload capture missing: %+v %v", detail, err)
	}
}

func TestSurgeMapLocalEscapedKeywordsAndHeaderPipes(t *testing.T) {
	for _, input := range []struct{ line, want string }{
		{`^http://x/ data-type=text data="hello \" status-code=999 world" status-code=201`, `hello " status-code=999 world`},
		{`^http://x/ data-type=text data="{"a":" status-code=999","b":"quote\" value"}" status-code=201`, `{"a":" status-code=999","b":"quote\" value"}`},
	} {
		rule, err := parseMapLocalLine(input.line)
		if err != nil || rule.Data != input.want || rule.Status != 201 {
			t.Fatalf("quoted content split as parameters: %#v %v", rule, err)
		}
	}
	headers, err := parseMapLocalHeaders(`Content-Security-Policy:default-src a|b|X-Literal:left\|field:value|X-Next: ok`)
	if err != nil || len(headers) != 3 || headers[0].Value != "default-src a|b" || headers[1].Value != "left|field:value" || headers[2].Name != "X-Next" {
		t.Fatalf("header pipes corrupted: %#v %v", headers, err)
	}
}
