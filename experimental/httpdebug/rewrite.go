package httpdebug

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// Compose separately scoped HTTP rules and scripts for one request. Neither
// extension enables the other, and only MITM may admit a TLS connection.
type httpProgram struct {
	*RewriteProgram
	scripts        *ScriptProgram
	environment    scriptEnvironment
	regex          *regexContext
	candidates     []string
	matched        map[httpRuleMatch]string
	message        httpMatchMessage
	connectionHost string
	connectionPort uint16
}

type httpRuleMatch struct {
	pattern   *rewriteRegexp
	condition *compiledHTTPMatch
}

func (e *Engine) httpProgram(metadata Metadata) *httpProgram {
	var rewrite *RewriteProgram
	var scripts *ScriptProgram
	if e.rewrite != nil && e.rewrite.scope.matches(metadata) {
		rewrite = e.rewrite
	}
	if e.scripts != nil && len(e.scripts.http) > 0 && e.scripts.scope.matches(metadata) {
		scripts = e.scripts
	}
	if rewrite == nil && scripts == nil {
		return nil
	}
	if rewrite == nil {
		rewrite = &RewriteProgram{limit: scripts.limit}
	}
	return &httpProgram{RewriteProgram: rewrite, scripts: scripts, environment: e.scriptEnvironment,
		connectionHost: metadata.Host, connectionPort: metadata.Port}
}

func (p *httpProgram) prepareMatcher(request *http.Request, address string) {
	if p.regex != nil {
		return
	}
	p.regex = newRegexContext(request.Context())
	p.matched = make(map[httpRuleMatch]string)
	p.message = httpMatchMessage{}
	if p.needsMatch || p.scripts != nil && p.scripts.needsMatch {
		p.message.method = request.Method
		p.message.requestHeaders = snapshotMatchHeaders(request.Header)
		p.message.requestHeaders.Del("Host")
		if request.Host != "" {
			p.message.requestHeaders.Set("Host", request.Host)
		}
	}
	p.candidates = []string{address}
	base := *request.URL
	for _, host := range []string{request.Host, p.connectionHost} {
		if host == "" {
			continue
		}
		if host == p.connectionHost && p.connectionPort != 0 {
			port := strconv.Itoa(int(p.connectionPort))
			if (base.Scheme == "https" && port != "443") || (base.Scheme != "https" && port != "80") {
				host = net.JoinHostPort(host, port)
			} else if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
		}
		base.Host = host
		candidate := base.String()
		if !slices.Contains(p.candidates, candidate) {
			p.candidates = append(p.candidates, candidate)
		}
	}
}

func (p *httpProgram) matchURL(pattern *rewriteRegexp, condition *compiledHTTPMatch, address string) (string, error) {
	if p.regex != nil && p.regex.ctx.Err() != nil {
		return "", p.regex.ctx.Err()
	}
	key := httpRuleMatch{pattern, condition}
	if result, found := p.matched[key]; found {
		return result, nil
	}
	candidates := p.candidates
	if len(candidates) == 0 {
		candidates = []string{address}
	}
	for _, candidate := range candidates {
		matched, err := pattern.match(candidate, p.regex)
		if err != nil {
			return "", err
		}
		if matched && condition != nil {
			matched, err = condition.matches(candidate, &p.message, p.regex)
			if err != nil {
				return "", err
			}
		}
		if matched {
			if p.matched != nil {
				p.matched[key] = candidate
			}
			return candidate, nil
		}
	}
	if p.matched != nil {
		p.matched[key] = ""
	}
	return "", nil
}

func (p *httpProgram) match(pattern *rewriteRegexp, condition *compiledHTTPMatch, address string) (bool, error) {
	matched, err := p.matchURL(pattern, condition, address)
	return matched != "", err
}

func (p *httpProgram) request(request *http.Request, id, address string, note func(string)) (local *http.Response, err error) {
	p.regex = nil
	p.prepareMatcher(request, address)
	var lease *bodyLease
	bufferedRequest, scriptedResponse := false, false
	defer func() {
		if lease != nil {
			if err == nil {
				if bufferedRequest {
					request.Body = lease.wrap(request.Body)
				}
				if scriptedResponse {
					local.Body = lease.wrap(local.Body)
				}
			}
			lease.release()
		}
	}()
	scripts, err := p.matchingScripts("request", address)
	if err != nil {
		return nil, err
	}
	bodyRules, err := p.hasBodyRules("request", address)
	if err != nil {
		return nil, err
	}
	if bodyRules && grpcFormat(request.Header) != grpcNone {
		note("Body rewrite skipped for gRPC; use a binary unary script for framed messages")
		bodyRules = false
	}
	needsBody, allowGRPC, limit := p.bodyProcessingOptions("request", request.Header, bodyRules, scripts)
	eligible := !needsBody || bodyEligible(request.Header, note, allowGRPC)
	encoding := contentEncoding(request.Header)
	if err := p.rewriteHeader("request", address, request.Header, &request.Host, note); err != nil {
		return nil, err
	}
	for _, rule := range p.urls {
		matched, err := p.matchURL(rule.pattern, rule.match, address)
		if err != nil {
			return nil, err
		}
		if matched == "" {
			continue
		}
		switch rule.options.Action {
		case "reject":
			note(rule.label)
			return localRewriteResponse(request, http.StatusForbidden, make(http.Header), []byte("Request rejected by B-box rewrite\n")), nil
		case "reject-200":
			note(rule.label)
			return localRewriteResponse(request, http.StatusOK, http.Header{"Content-Type": {"text/plain; charset=utf-8"}}, nil), nil
		case "reject-dict":
			note(rule.label)
			return localRewriteResponse(request, http.StatusOK, http.Header{"Content-Type": {"application/json"}}, []byte("{}")), nil
		case "reject-tinygif":
			note(rule.label)
			const transparentPixel = "GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00;"
			return localRewriteResponse(request, http.StatusOK, http.Header{"Content-Type": {"image/gif"}}, []byte(transparentPixel)), nil
		}
		replacement := rule.options.Replacement
		redirect := rule.options.Action != "header"
		if redirect && strings.Contains(replacement, gatewayPlaceholder) {
			gateway := ""
			if p.environment.gateway != nil {
				gateway = p.environment.gateway()
			}
			ip := net.ParseIP(gateway)
			if ip == nil {
				note(rule.label + ": skipped: outgoing interface has no default gateway")
				continue
			}
			gateway = ip.String()
			if ip.To4() == nil {
				gateway = "[" + gateway + "]"
			}
			replacement = strings.ReplaceAll(replacement, gatewayPlaceholder, gateway)
		}
		next, err := boundedReplace(rule.pattern, matched, replacement, 0, p.regex)
		if err != nil {
			return nil, err
		}
		// ws is the HTTP Upgrade transport. Keep the URL's host/path/query
		// and existing Upgrade headers while using net/http's HTTP transport.
		if rule.options.Action == "header" {
			next = rewriteWebSocketURL(next)
		}
		target, err := parseRewriteTarget(next, redirect)
		if err != nil {
			note(rule.label + ": invalid rewritten URL discarded: " + err.Error())
			continue
		}
		note(rule.label)
		if redirect {
			status, _ := strconv.Atoi(rule.options.Action)
			location := target.String()
			if target.Fragment == "" && strings.HasSuffix(next, "#") {
				location += "#"
			}
			return localRewriteResponse(request, status, http.Header{"Location": []string{location}}, nil), nil
		}
		request.URL, request.Host = target, target.Host
		break
	}
	for _, rule := range p.remote {
		matched, err := p.matchURL(rule.pattern, rule.match, address)
		if err != nil {
			return nil, err
		}
		if matched == "" {
			continue
		}
		next, err := boundedReplace(rule.pattern, matched, rule.options.Replacement, 0, p.regex)
		if err != nil {
			return nil, err
		}
		target, err := parseRewriteURL(next)
		if err != nil {
			return nil, err
		}
		request.URL = target
		if !rule.options.PreserveHost {
			request.Host = target.Host
		}
		note(rule.label)
		break
	}
	var data []byte
	var inputSize int64
	available := false
	// Even a header-only request script may generate a bounded mock body.
	if needsBody && eligible || len(scripts) > 0 {
		lease = reserveBodyWork(0)
		if lease == nil {
			note("Body processing skipped: global body budget exhausted; original stream preserved")
		}
	}
	if needsBody && eligible && lease != nil {
		bufferedRequest = true
		var err error
		data, available, inputSize, err = readRewriteBodySize(request.Context(), &request.Body, encoding, limit, false, note, lease)
		if err != nil {
			return nil, err
		}
		inputSize = max(inputSize, int64(len(data)))
		if available && bodyRules && exceedsBodyLimit(inputSize, p.bodyLimit("request")) {
			note("Body rewrite skipped: request exceeds rewrite max_body_bytes; scripts use their own limits")
			bodyRules = false
		}
		if available && bodyRules {
			var changed bool
			data, changed, err = p.rewriteBody("request", address, data, note)
			if err != nil {
				return nil, err
			}
			if changed {
				inputSize = int64(len(data))
				replaceRequestBody(request, data)
			}
		}
	}
	for _, script := range scripts {
		if script.options.RequiresBody && available && exceedsBodyLimit(inputSize, script.options.MaxBodyBytes) {
			note(script.label + ": skipped oversized request body")
			continue
		}
		if lease != nil && (!script.options.RequiresBody || available) {
			scriptData, ready, grpc, err := prepareHTTPScriptBody(script, request.Header, data, false, note, lease)
			if err != nil {
				return nil, err
			}
			if !ready {
				continue
			}
			result, err := runHTTPScript(request, nil, script, id, scriptData, p.environment, note, lease)
			if err != nil {
				var invalid *scriptResultError
				if errors.As(err, &invalid) || errors.Is(err, errRewriteSize) {
					return nil, err
				}
				message := script.label + ": script skipped; original message preserved: " + err.Error()
				note(message)
				writeLog("warn", message)
				result = scriptResult{}
			}
			if result.abort {
				return nil, errScriptAbort
			}
			if grpc != nil {
				result, err = grpc.result(result, request.Header, lease)
				if err != nil {
					return nil, fmt.Errorf("invalid gRPC script result: %w", err)
				}
			}
			if result.headers != nil {
				request.Header = result.headers
				if result.host != "" {
					request.Host = result.host
				}
			}
			if result.url != "" {
				request.URL, err = parseRewriteURL(result.url)
				if err != nil {
					return nil, err
				}
				if result.host == "" {
					request.Host = request.URL.Host
				}
			}
			if result.method != "" {
				request.Method = result.method
			}
			if result.bodySet {
				data, available, bufferedRequest = result.body, true, true
				inputSize = int64(len(data))
				if grpc != nil {
					replaceGRPCRequestBody(request, result.body)
				} else {
					replaceRequestBody(request, result.body)
				}
			}
			if result.response != nil {
				scriptedResponse = true
				return result.response, nil
			}
		} else {
			note(script.label + ": skipped unavailable body or exhausted body budget")
		}
	}
	for i, rule := range p.local {
		matched, err := p.match(rule.pattern, rule.match, address)
		if err != nil {
			return nil, err
		}
		if !matched {
			continue
		}
		data := p.data[i]
		var resourceLease *bodyLease
		var source *processingResource
		if i < len(p.sources) {
			source = p.sources[i]
		}
		if source != nil {
			value, lease, err := p.environment.resources.get(request.Context(), source)
			if err != nil {
				message := rule.label + ": Map Local skipped: " + err.Error()
				note(message)
				writeLog("warn", message)
				break
			}
			data, resourceLease = value.data, lease
		}
		headers, _ := rewriteHeaders(rule.options.Headers)
		if headers.Get("Content-Type") == "" {
			if source != nil {
				headers.Set("Content-Type", source.contentType())
			} else {
				switch rule.options.DataType {
				case "tiny-gif":
					headers.Set("Content-Type", "image/gif")
				case "base64":
					headers.Set("Content-Type", "application/octet-stream")
				default:
					headers.Set("Content-Type", "text/plain; charset=utf-8")
				}
			}
		}
		note(rule.label + ": local response")
		response := localRewriteResponse(request, rule.options.Status, headers, data)
		if resourceLease != nil {
			response.Body = resourceLease.wrap(response.Body)
			resourceLease.release()
		}
		return response, nil
	}
	if err := validRewriteRequest(request); err != nil {
		return nil, err
	}
	return nil, nil
}

func (p *httpProgram) response(request *http.Request, response *http.Response, id, address string, note func(string)) (err error) {
	p.prepareMatcher(request, address)
	if p.needsMatch || p.scripts != nil && p.scripts.needsMatch {
		p.message.status = strconv.Itoa(response.StatusCode)
		p.message.responseHeaders = snapshotMatchHeaders(response.Header)
		p.matched = make(map[httpRuleMatch]string)
	}
	var lease *bodyLease
	bufferedResponse := false
	defer func() {
		if lease != nil {
			if err == nil && bufferedResponse {
				response.Body = lease.wrap(response.Body)
			}
			lease.release()
		}
	}()
	scripts, err := p.matchingScripts("response", address)
	if err != nil {
		return err
	}
	bodyRules, err := p.hasBodyRules("response", address)
	if err != nil {
		return err
	}
	if bodyRules && grpcFormat(response.Header) != grpcNone {
		note("Body rewrite skipped for gRPC; use a binary unary script for framed messages")
		bodyRules = false
	}
	needsBody, allowGRPC, limit := p.bodyProcessingOptions("response", response.Header, bodyRules, scripts)
	eligible := true
	if needsBody {
		if response.StatusCode == http.StatusSwitchingProtocols || request.Method == http.MethodHead || response.StatusCode == http.StatusPartialContent {
			note("Body processing skipped for HEAD, partial content or protocol upgrade")
			eligible = false
		} else {
			eligible = bodyEligible(response.Header, note, allowGRPC)
		}
	}
	encoding := contentEncoding(response.Header)
	if err := p.rewriteHeader("response", address, response.Header, nil, note); err != nil {
		return err
	}
	var data []byte
	var inputSize int64
	available := false
	if needsBody && eligible || len(scripts) > 0 {
		lease = reserveBodyWork(0)
		if lease == nil {
			note("Body processing skipped: global body budget exhausted; original stream preserved")
		} else if needsBody && eligible {
			bufferedResponse = true
			var err error
			data, available, inputSize, err = readRewriteBodySize(request.Context(), &response.Body, encoding, limit, true, note, lease)
			if err != nil {
				return err
			}
			inputSize = max(inputSize, int64(len(data)))
			if available && bodyRules && exceedsBodyLimit(inputSize, p.bodyLimit("response")) {
				note("Body rewrite skipped: response exceeds rewrite max_body_bytes; scripts use their own limits")
				bodyRules = false
			}
			if available && bodyRules {
				var changed bool
				data, changed, err = p.rewriteBody("response", address, data, note)
				if err != nil {
					return err
				}
				if changed {
					inputSize = int64(len(data))
					replaceResponseBody(response, data)
				}
			}
		}
	}
	for _, script := range scripts {
		if lease == nil || script.options.RequiresBody && (!available || exceedsBodyLimit(inputSize, script.options.MaxBodyBytes)) {
			note(script.label + ": skipped unavailable or oversized response body or exhausted body budget")
		} else {
			scriptData, ready, grpc, err := prepareHTTPScriptBody(script, response.Header, data, true, note, lease)
			if err != nil {
				return err
			}
			if !ready {
				continue
			}
			result, err := runHTTPScript(request, response, script, id, scriptData, p.environment, note, lease)
			if err != nil {
				var invalid *scriptResultError
				if errors.As(err, &invalid) {
					return err
				}
				message := script.label + ": script skipped; original message preserved: " + err.Error()
				note(message)
				writeLog("warn", message)
				result = scriptResult{}
			}
			if result.abort {
				return errScriptAbort
			}
			if grpc != nil {
				result, err = grpc.result(result, response.Header, lease)
				if err != nil {
					return fmt.Errorf("invalid gRPC script result: %w", err)
				}
			}
			if result.status != 0 {
				if response.StatusCode == http.StatusSwitchingProtocols {
					return errors.New("script cannot change the status of a protocol upgrade")
				}
				response.StatusCode = result.status
				response.Status = fmt.Sprintf("%d %s", result.status, http.StatusText(result.status))
			}
			if result.headers != nil {
				response.Header = result.headers
			}
			if result.bodySet {
				bufferedResponse = true
				data, available = result.body, true
				inputSize = int64(len(data))
				if grpc != nil {
					replaceGRPCResponseBody(response, result.body)
				} else {
					replaceResponseBody(response, result.body)
				}
			}
		}
	}
	normalizeResponseBody(request, response)
	return nil
}

func (p *httpProgram) rewriteHeader(phase, address string, header http.Header, host *string, note func(string)) error {
	for _, rule := range p.headers {
		if rule.options.Phase != phase {
			continue
		}
		matched, err := p.match(rule.pattern, rule.match, address)
		if err != nil {
			return err
		}
		if !matched {
			continue
		}
		key := http.CanonicalHeaderKey(rule.options.Header)
		values := header.Values(key)
		isHost := host != nil && key == "Host"
		if isHost {
			values = []string{*host}
		}
		before := slices.Clone(values)
		switch rule.options.Operation {
		case "add":
			values = append(append([]string(nil), values...), rule.options.Value)
		case "delete":
			values = nil
		case "replace":
			if len(values) > 0 {
				values = []string{rule.options.Value}
			}
		case "replace_regex":
			values = append([]string(nil), values...)
			for i, value := range values {
				var err error
				values[i], err = boundedReplace(rule.regex, value, rule.options.Replacement, 0, p.regex)
				if err != nil {
					return err
				}
				if !httpguts.ValidHeaderFieldValue(values[i]) {
					return errors.New("header rewrite produced an invalid field value")
				}
			}
		}
		if slices.Equal(before, values) {
			continue
		}
		if isHost {
			if len(values) != 1 || values[0] == "" {
				return errors.New("header rewrite produced an empty Host")
			}
			*host = values[0]
		} else if len(values) == 0 {
			header.Del(key)
		} else {
			header[key] = values
		}
		note(rule.label)
	}
	return nil
}

func (p *httpProgram) matchingScripts(phase, address string) ([]*compiledScript, error) {
	var result []*compiledScript
	if p.scripts == nil {
		return nil, nil
	}
	for i := range p.scripts.http {
		script := &p.scripts.http[i]
		if script.options.Phase == phase {
			matched, err := p.match(script.pattern, script.match, address)
			if err != nil {
				return nil, err
			}
			if matched {
				result = append(result, script)
			}
		}
	}
	return result, nil
}

// Buffer once using the largest participating limit. A smaller rule's limit
// applies only to that processor, so another matching script can still run.
// Zero is the configured unlimited value and dominates every finite limit.
func (p *httpProgram) bodyProcessingOptions(phase string, header http.Header, bodyRules bool, scripts []*compiledScript) (needsBody, allowGRPC bool, limit int64) {
	if bodyRules {
		needsBody, limit = true, p.bodyLimit(phase)
	}
	for _, script := range scripts {
		if !script.options.RequiresBody {
			continue
		}
		allowGRPC = allowGRPC || unaryGRPCScript(header, script) != nil
		if !needsBody {
			limit = script.options.MaxBodyBytes
		} else if limit == 0 || script.options.MaxBodyBytes == 0 {
			limit = 0
		} else {
			limit = max(limit, script.options.MaxBodyBytes)
		}
		needsBody = true
	}
	return
}

func prepareHTTPScriptBody(script *compiledScript, header http.Header, data []byte, response bool, note func(string), lease *bodyLease) ([]byte, bool, *unaryGRPCBody, error) {
	if !script.options.RequiresBody {
		return nil, true, nil, nil
	}
	grpc := unaryGRPCScript(header, script)
	if grpcFormat(header) != grpcNone && grpc == nil {
		note(script.label + ": skipped gRPC body without explicit unary mode")
		return nil, false, nil, nil
	}
	if grpc != nil {
		data, ready, err := grpc.prepare(data, response, note, lease)
		return data, ready, grpc, err
	}
	return data, true, nil, nil
}

func (p *httpProgram) hasBodyRules(phase, address string) (bool, error) {
	for _, rule := range p.bodies {
		if rule.options.Phase == phase {
			matched, err := p.match(rule.pattern, rule.match, address)
			if err != nil {
				return false, err
			}
			if matched {
				return true, nil
			}
		}
	}
	return false, nil
}

func localRewriteResponse(request *http.Request, status int, header http.Header, body []byte) *http.Response {
	response := &http.Response{StatusCode: status, Status: fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: header,
		Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: request}
	header.Set("Content-Length", strconv.Itoa(len(body)))
	normalizeResponseBody(request, response)
	return response
}

func validRewriteRequest(request *http.Request) error {
	if _, err := parseRewriteURL(request.URL.String()); err != nil {
		return err
	}
	u, err := url.Parse("http://" + request.Host)
	if err != nil || u.Host != request.Host || u.User != nil || !validHost(normalizeHost(u.Hostname())) || strings.ContainsAny(request.Host, "\r\n") {
		return errors.New("rewrite produced an invalid Host")
	}
	if port := u.Port(); port != "" {
		if _, err = netPort(port); err != nil {
			return err
		}
	}
	if !httpguts.ValidHeaderFieldName(request.Method) || request.Method == http.MethodConnect {
		return errors.New("rewrite produced an unsupported HTTP method")
	}
	return nil
}

func sameRewriteOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if u.Port() != "" {
			return u.Port()
		}
		if u.Scheme == "https" {
			return "443"
		}
		return "80"
	}
	return a.Scheme == b.Scheme && normalizeHost(a.Hostname()) == normalizeHost(b.Hostname()) && port(a) == port(b)
}
