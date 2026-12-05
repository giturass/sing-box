package httpdebug

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRewriteLocalRedirectAndRejectCapturePOSTAndPUTWithBoundedStalls(t *testing.T) {
	for _, action := range []string{"302", "307", "reject"} {
		for _, method := range []string{http.MethodPost, http.MethodPut} {
			for _, stalled := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/stalled=%v", action, method, stalled), func(t *testing.T) {
					e, store := testEngine(t, Config{})
					config := `{"enabled":true,"url_rewrite":[{"pattern":"^.*$","action":"` + action + `"`
					if action != "reject" {
						config += `,"replacement":"https://redirect.test/untouched"`
					}
					config += `}],"header_rewrite":[{"pattern":".","phase":"response","header":"Location","operation":"replace","value":"https://wrong.test/"}],"body_rewrite":[{"pattern":".","phase":"response","regex":"Request","replacement":"Changed"}]}`
					e.rewrite = rewriteProgram(t, config).RewriteProgram
					e.scripts = scriptProgram(t, `{"enabled":true,"http":[{"pattern":".","phase":"response","requires_body":true,"source":"$done({body:'wrong-script',headers:{'X-Wrong':'yes'}});"}]}`)
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					client, inbound, err := mitmTCPPair(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer client.Close()
					defer inbound.Close()
					deadline, _ := ctx.Deadline()
					if err = client.SetDeadline(deadline); err != nil {
						t.Fatal(err)
					}
					var dials atomic.Int32
					if !e.Handle(ctx, inbound, Metadata{Host: "example.test", Port: 80, Protocol: "http"}, func(context.Context) (net.Conn, error) {
						dials.Add(1)
						return nil, errors.New("local response reached upstream")
					}, nil, nil) {
						t.Fatal("local request was not accepted")
					}
					upload := "uploaded"
					if stalled {
						upload = "part"
					}
					started := time.Now()
					if _, err = io.WriteString(client, method+" /local HTTP/1.1\r\nHost: example.test\r\nContent-Length: 8\r\nConnection: close\r\n\r\n"+upload); err != nil {
						t.Fatal(err)
					}
					response, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: method})
					if err != nil {
						t.Fatal("local response waited for the unsent upload suffix:", err)
					}
					body, err := io.ReadAll(response.Body)
					response.Body.Close()
					wantStatus, wantBody, wantLocation := http.StatusForbidden, "Request rejected by B-box rewrite\n", ""
					if action != "reject" {
						wantStatus = map[string]int{"302": 302, "307": 307}[action]
						wantBody, wantLocation = "", "https://redirect.test/untouched"
					}
					if err != nil || response.StatusCode != wantStatus || string(body) != wantBody || response.Header.Get("Location") != wantLocation || response.Header.Get("X-Wrong") != "" || dials.Load() != 0 {
						t.Fatalf("local response changed: status=%d body=%q headers=%v dials=%d error=%v", response.StatusCode, body, response.Header, dials.Load(), err)
					}
					if stalled && (time.Since(started) > 4*time.Second || !response.Close) {
						t.Fatal("local upload was not bounded and closed")
					}
					item := waitComplete(t, store, 1)[0]
					detail, err := store.detailWithBodies(item.ID)
					if err != nil || detail.Request.Method != method || string(detail.RequestBody) != upload || detail.Request.BodyComplete == stalled || string(detail.ResponseBody) != wantBody || detail.Response.Status != wantStatus {
						t.Fatalf("local upload/response capture mismatch: %+v error=%v", detail, err)
					}
					encoded, _ := json.Marshal(detail)
					if stalled && !strings.Contains(string(encoded), "Local response upload capture incomplete") {
						t.Fatal("stalled local upload has no incomplete-capture diagnostic")
					}
				})
			}
		}
	}
}

func TestRewriteURLCandidatesDeduplicateNonDefaultPorts(t *testing.T) {
	for _, test := range []struct {
		name, address, host, connection string
		port                            uint16
		want                            []string
	}{
		{"http-same", "http://example.test:8080/path?q=%2F", "example.test:8080", "example.test", 8080, []string{"http://example.test:8080/path?q=%2F"}},
		{"https-same", "https://example.test:8443/path?q=%2F", "example.test:8443", "example.test", 8443, []string{"https://example.test:8443/path?q=%2F"}},
		{"ipv6-same", "https://[2001:db8::1]:8443/path?q=%2F", "[2001:db8::1]:8443", "2001:db8::1", 8443, []string{"https://[2001:db8::1]:8443/path?q=%2F"}},
		{"distinct-host", "https://line.test:8443/path", "visible.test:8443", "visible.test", 8443, []string{"https://line.test:8443/path", "https://visible.test:8443/path"}},
		{"distinct-port", "https://example.test:8443/path", "example.test:8443", "example.test", 9443, []string{"https://example.test:8443/path", "https://example.test:9443/path"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			program := rewriteProgram(t, `{}`)
			program.connectionHost, program.connectionPort = test.connection, test.port
			request, err := http.NewRequest(http.MethodGet, test.address, nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Host = test.host
			program.prepareMatcher(request, test.address)
			if !reflect.DeepEqual(program.candidates, test.want) {
				t.Fatalf("candidates = %v, want %v", program.candidates, test.want)
			}
		})
	}
}
