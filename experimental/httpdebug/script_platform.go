package httpdebug

import (
	"context"
	"errors"
	"net/url"
	"reflect"

	"github.com/dop251/goja"
)

type ScriptNotification struct{ Title, Subtitle, Body, URL string }

func installScriptPlatform(vm *goja.Runtime, ctx context.Context, environment scriptEnvironment) {
	network := map[string]any{}
	if environment.network != nil {
		network = environment.network()
	}
	_ = vm.Set("$network", network)
	_ = vm.Set("$notification", map[string]any{"post": func(call goja.FunctionCall) goja.Value {
		text := func(index int) string {
			value := call.Argument(index)
			if value.ExportType() != reflect.TypeFor[string]() {
				panic(vm.NewTypeError("notification text must be a string"))
			}
			return value.String()
		}
		notification := ScriptNotification{Title: text(0), Subtitle: text(1), Body: text(2)}
		if value := call.Argument(3); !missingScriptValue(value) {
			object, ok := value.(*goja.Object)
			if !ok || object.ClassName() != "Object" {
				panic(vm.NewTypeError("notification options must be an object"))
			}
			for _, key := range object.Keys() {
				if key != "url" && key != "action" {
					panic(vm.NewTypeError("unsupported notification option %s", key))
				}
				field := object.Get(key)
				if missingScriptValue(field) || field.ExportType() != reflect.TypeFor[string]() {
					panic(vm.NewTypeError("notification option %s must be a string", key))
				}
				if key == "action" && field.String() != "open-url" {
					panic(vm.NewTypeError("notification action must be open-url"))
				}
				if key == "url" {
					notification.URL = field.String()
				}
			}
		}
		if notification.URL != "" {
			target, err := url.Parse(notification.URL)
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
		if err := environment.notify(notification); err != nil {
			panic(vm.NewGoError(err))
		}
		return goja.Undefined()
	}})
}
