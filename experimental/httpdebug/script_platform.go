package httpdebug

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/dop251/goja"
)

type ScriptNotification struct {
	Title, Subtitle, Body, URL, Action, ClipboardText, MediaURL, MediaMIME string
	MediaData                                                              []byte
	AutoDismiss, Sound                                                     bool
}

const scriptNotificationMediaLimit = 2 * 1024 * 1024
const scriptNotificationTextLimit = 64 * 1024

func installScriptPlatform(vm *goja.Runtime, ctx context.Context, environment scriptEnvironment, policies ...scriptHTTPPolicy) {
	if environment.platformInfo != nil {
		info := vm.Get("$environment")
		if missingScriptValue(info) {
			info = vm.ToValue(map[string]string{"surge-version": "B-box"})
			_ = vm.Set("$environment", info)
		}
		for key, value := range environment.platformInfo() {
			if key == "system" || key == "language" || key == "device-model" {
				_ = info.ToObject(vm).Set(key, value)
			}
		}
	}
	network := scriptNetworkSnapshot(environment.network)
	_ = vm.Set("$network", network)
	_ = vm.Set("$notification", map[string]any{"post": func(call goja.FunctionCall) goja.Value {
		lease := reserveBodyWork(0)
		if lease == nil {
			panic(vm.NewGoError(errors.New("notification body budget exhausted")))
		}
		defer lease.release()
		var textSize int64
		boundedText := func(value goja.Value, limit int64) string {
			data, err := decodeScriptBody(value, false, max(1, limit), lease)
			if err != nil || int64(len(data)) > limit {
				panic(vm.NewTypeError("notification text exceeds its size limit or is not a string"))
			}
			return string(data)
		}
		text := func(index int) string {
			value := call.Argument(index)
			if missingScriptValue(value) {
				return ""
			}
			if value.ExportType() != reflect.TypeFor[string]() {
				panic(vm.NewTypeError("notification text must be a string"))
			}
			text := boundedText(value, scriptNotificationTextLimit-textSize)
			textSize += int64(len(text))
			if textSize > scriptNotificationTextLimit {
				panic(vm.NewTypeError("notification text exceeds 64 KiB"))
			}
			return text
		}
		notification := ScriptNotification{Title: text(0), Subtitle: text(1), Body: text(2), Sound: true}
		var hasText bool
		var mediaBase64, mediaMIME string
		var hasMediaBase64, hasMediaMIME bool
		var hasURL, hasMediaURL bool
		if value := call.Argument(3); !missingScriptValue(value) {
			object, ok := value.(*goja.Object)
			if !ok || object.ClassName() != "Object" {
				panic(vm.NewTypeError("notification options must be an object"))
			}
			for _, key := range object.Keys() {
				if key != "url" && key != "action" && key != "text" && key != "media-url" && key != "media-base64" && key != "media-base64-mime" && key != "auto-dismiss" && key != "sound" {
					panic(vm.NewTypeError("unsupported notification option %s", key))
				}
				field := object.Get(key)
				if key == "auto-dismiss" || key == "sound" {
					if missingScriptValue(field) || field.ExportType() != reflect.TypeFor[bool]() {
						panic(vm.NewTypeError("notification option %s must be a boolean", key))
					}
					if key == "sound" {
						notification.Sound = field.ToBoolean()
					} else {
						notification.AutoDismiss = field.ToBoolean()
					}
					continue
				}
				if missingScriptValue(field) || field.ExportType() != reflect.TypeFor[string]() {
					panic(vm.NewTypeError("notification option %s must be a string", key))
				}
				switch key {
				case "url":
					notification.URL = boundedText(field, 8192)
					hasURL = true
				case "action":
					notification.Action = boundedText(field, 32)
				case "text":
					notification.ClipboardText, hasText = boundedText(field, scriptNotificationTextLimit), true
				case "media-url":
					notification.MediaURL = boundedText(field, 8192)
					hasMediaURL = true
				case "media-base64":
					mediaBase64 = boundedText(field, int64(base64.StdEncoding.EncodedLen(scriptNotificationMediaLimit)))
					hasMediaBase64 = true
				case "media-base64-mime":
					mediaMIME = boundedText(field, 128)
					hasMediaMIME = true
				}
			}
		}
		if int64(len(notification.Title)+len(notification.Subtitle)+len(notification.Body)+len(notification.ClipboardText)) > scriptNotificationTextLimit {
			panic(vm.NewTypeError("notification text exceeds 64 KiB"))
		}
		if hasURL && notification.URL == "" || hasMediaURL && notification.MediaURL == "" {
			panic(vm.NewTypeError("notification URL must not be empty"))
		}
		if notification.Action == "" && notification.URL != "" {
			notification.Action = "open-url"
		}
		switch notification.Action {
		case "":
			if hasText {
				panic(vm.NewTypeError("notification text requires the clipboard action"))
			}
		case "open-url":
			if notification.URL == "" || hasText {
				panic(vm.NewTypeError("open-url requires url and does not accept clipboard text"))
			}
		case "clipboard":
			if !hasText || notification.URL != "" {
				panic(vm.NewTypeError("clipboard requires text and does not accept url"))
			}
		default:
			panic(vm.NewTypeError("notification action must be open-url or clipboard"))
		}
		for _, rawURL := range []string{notification.URL, notification.MediaURL} {
			if rawURL == "" {
				continue
			}
			target, err := url.Parse(rawURL)
			if err != nil || target.Host == "" || target.User != nil || target.Scheme != "https" && target.Scheme != "http" {
				panic(vm.NewTypeError("notification URL must be HTTP(S) without credentials"))
			}
		}
		if err := ctx.Err(); err != nil {
			panic(vm.NewGoError(err))
		}
		if environment.notify == nil {
			panic(vm.NewGoError(errors.New("notifications require the running local service")))
		}
		if hasMediaBase64 || hasMediaMIME {
			if notification.MediaURL != "" || !hasMediaBase64 || !hasMediaMIME || mediaBase64 == "" || mediaMIME == "" {
				panic(vm.NewTypeError("media-base64 requires MIME and cannot be combined with media-url"))
			}
			decodedLength := base64.StdEncoding.DecodedLen(len(mediaBase64)) - strings.Count(mediaBase64[max(0, len(mediaBase64)-2):], "=")
			if decodedLength > scriptNotificationMediaLimit || !lease.addWork(int64(decodedLength)) {
				panic(vm.NewTypeError("notification media exceeds 2 MiB"))
			}
			var err error
			notification.MediaData, err = base64.StdEncoding.Strict().DecodeString(mediaBase64)
			if err != nil {
				panic(vm.NewTypeError("notification media-base64 is invalid"))
			}
			notification.MediaMIME, err = scriptNotificationMediaMIME(notification.MediaData, mediaMIME)
			if err != nil {
				panic(vm.NewGoError(err))
			}
		}
		if notification.MediaURL != "" {
			mediaLease := reserveBodyWork(0)
			if mediaLease == nil {
				panic(vm.NewGoError(errors.New("notification media body budget exhausted")))
			}
			defer mediaLease.release()
			policy := scriptHTTPPolicy{unrestricted: true}
			if len(policies) > 0 {
				policy = policies[0]
			}
			var err error
			notification.MediaData, notification.MediaMIME, err = fetchScriptNotificationMedia(ctx, environment, notification.MediaURL, policy, mediaLease)
			if err != nil {
				panic(vm.NewGoError(err))
			}
		}
		if err := ctx.Err(); err != nil {
			panic(vm.NewGoError(err))
		}
		if err := environment.notify(notification); err != nil {
			panic(vm.NewGoError(err))
		}
		return goja.Undefined()
	}})
}

func scriptNotificationMediaMIME(data []byte, declared string) (string, error) {
	detected := http.DetectContentType(data)
	switch detected {
	case "image/png", "image/jpeg", "image/gif", "image/webp":
	default:
		return "", errors.New("notification media must be a PNG, JPEG, GIF or WebP image")
	}
	if declared != "" {
		kind, _, err := mime.ParseMediaType(declared)
		if err != nil || kind != detected {
			return "", errors.New("notification media MIME does not match its image data")
		}
	}
	return detected, nil
}

func fetchScriptNotificationMedia(ctx context.Context, environment scriptEnvironment, address string, policy scriptHTTPPolicy, lease *bodyLease) ([]byte, string, error) {
	if environment.dial == nil {
		return nil, "", errors.New("notification media requires the running local service")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	transport := newRewriteTransport(ctx, environment.dial, environment.roots)
	dials := &scriptHTTPDialGate{dial: transport.DialContext}
	transport.DialContext = dials.dialContext
	transport.DisableKeepAlives = true
	defer func() { cancel(); dials.close(); transport.CloseIdleConnections(); dials.workers.Wait() }()
	client := &http.Client{Transport: transport, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("notification media redirect limit exceeded")
		}
		return validateScriptHTTPDestination(request, policy)
	}}
	limit := int64(scriptNotificationMediaLimit)
	if policy.maxBodyBytes > 0 {
		limit = min(limit, policy.maxBodyBytes)
	}
	response, body, err := performScriptHTTPRequest(ctx, client, scriptHTTPRequestOptions{url: address, method: "GET", headers: make(http.Header), binary: true}, limit, policy, lease)
	if err != nil {
		return nil, "", err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, "", fmt.Errorf("notification media HTTP status %d", response.StatusCode)
	}
	kind, err := scriptNotificationMediaMIME(body, "")
	return body, kind, err
}

func scriptNetworkSnapshot(read func() map[string]any) map[string]any {
	if read == nil {
		return map[string]any{}
	}
	return cloneScriptNetwork(read())
}

// Network snapshots contain JSON values supplied by the platform. Copies keep
// scripts from mutating another invocation's event history through Goja maps.
func cloneScriptNetwork(source map[string]any) map[string]any {
	result := make(map[string]any, len(source))
	for key, value := range source {
		result[key] = cloneScriptNetworkValue(value)
	}
	return result
}

func cloneScriptNetworkValue(value any) any {
	switch value := value.(type) {
	case map[string]any:
		return cloneScriptNetwork(value)
	case map[string]string:
		result := make(map[string]any, len(value))
		for key, item := range value {
			result[key] = item
		}
		return result
	case []string:
		return slices.Clone(value)
	case []any:
		result := make([]any, len(value))
		for index, item := range value {
			result[index] = cloneScriptNetworkValue(item)
		}
		return result
	default:
		return value
	}
}

func scriptNetworkEventData(before, after map[string]any) map[string]any {
	data := cloneScriptNetwork(after)
	data["before"], data["after"] = cloneScriptNetwork(before), cloneScriptNetwork(after)
	return data
}
