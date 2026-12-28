package main

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"time"

	"github.com/dop251/goja"
	"github.com/dop251/goja/parser"
)

const (
	scriptRunTimeout = 15 * time.Second
	rewriteTimeout   = 3 * time.Second
	scriptOutputSize = 2048
	scriptStoreBytes = 4096
	scriptStoreKeys  = 64
)

func scriptNumberOption(value goja.Value, scale time.Duration, fallback time.Duration) time.Duration {
	if value == nil || goja.IsUndefined(value) || goja.IsNull(value) {
		return fallback
	}
	number := value.ToFloat()
	if math.IsNaN(number) || math.IsInf(number, 0) || number <= 0 {
		return fallback
	}
	if number >= float64(scriptTimeout)/float64(scale) {
		return scriptTimeout
	}
	return time.Duration(number * float64(scale))
}

func scriptOutput(vm *goja.Runtime, value goja.Value, err error) (text, failure string) {
	defer func() {
		if recover() != nil {
			text, failure = "", "script output conversion failed"
		}
	}()
	if err == nil && value != nil && !goja.IsUndefined(value) && !goja.IsNull(value) {
		if exception := vm.Try(func() { text = value.String() }); exception != nil {
			err = exception
		}
	}
	if err != nil {
		failure = err.Error()
		if failure == "" {
			failure = "script failed"
		}
	}
	return text, failure
}

func (state *engine) run(parent context.Context, job script, event flow) error {
	_, err := state.runDone(parent, job, event)
	return err
}

func (state *engine) runDone(parent context.Context, job script, event flow) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(parent, scriptRunTimeout)
	defer cancel()
	vm := goja.New()
	vm.SetParserOptions(parser.WithDisableSourceMaps)
	vm.SetMaxCallStackSize(128)
	stop := context.AfterFunc(ctx, func() { vm.Interrupt("time limit") })
	defer stop()

	var output strings.Builder
	values := map[string]string{}
	appendLine := func(text string) {
		if output.Len()+len(text) < scriptOutputSize && !strings.ContainsRune(text, 0) {
			output.WriteString(text)
			output.WriteByte('\n')
		}
	}
	sni := ""
	if event.Decrypted {
		sni = event.Host
	}
	vm.Set("flow", map[string]any{
		"id": event.ID, "device_id": event.DeviceID, "host": event.Host,
		"sni": sni, "method": event.Method, "path": event.Path, "status": event.Status, "status_code": event.Status,
		"url": event.URL(), "req_headers": event.RequestHeaders, "resp_headers": event.ResponseHeaders,
		"req_body": event.RequestBody, "resp_body": event.ResponseBody,
		"request_headers": event.RequestHeaders, "response_headers": event.ResponseHeaders,
		"request_body": event.RequestBody, "response_body": event.ResponseBody,
		"fixture": event.Fixture, "decrypted": event.Decrypted,
	})
	logCall := func(call goja.FunctionCall) goja.Value {
		parts := make([]string, 0, len(call.Arguments))
		for _, argument := range call.Arguments {
			parts = append(parts, argument.String())
		}
		appendLine(strings.Join(parts, " "))
		return goja.Undefined()
	}
	vm.Set("log", logCall)
	vm.Set("console", map[string]any{"log": logCall, "warn": logCall, "error": logCall})
	var doneValue map[string]any
	vm.Set("$done", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) == 0 {
			return goja.Undefined()
		}
		if exported, ok := call.Argument(0).Export().(map[string]any); ok {
			doneValue = exported
		}
		return call.Argument(0)
	})
	vm.Set("$request", map[string]any{
		"url": event.URL(), "method": event.Method, "headers": flattenHeaders(event.RequestHeaders),
		"body": event.RequestBody,
	})
	vm.Set("$response", map[string]any{
		"status": event.Status, "headers": flattenHeaders(event.ResponseHeaders),
		"body": event.ResponseBody,
	})
	notify := func(call goja.FunctionCall) goja.Value {
		parts := make([]string, 0, len(call.Arguments))
		for _, argument := range call.Arguments {
			parts = append(parts, argument.String())
		}
		appendLine(strings.Join(parts, ": "))
		return goja.Undefined()
	}
	vm.Set("$notification", map[string]any{"post": notify, "notify": notify})
	vm.Set("$persistentStore", map[string]any{
		"read": func(key string) string {
			if value, found := values[key]; found {
				return value
			}
			if key == "" || len(key) > 128 {
				return ""
			}
			value, err := state.db.readValue(ctx, job.ID, key)
			if err != nil {
				panic(vm.NewTypeError("persistent store read failed"))
			}
			return value
		},
		"write": func(value, key string) bool {
			_, exists := values[key]
			if (!exists && len(values) >= scriptStoreKeys) || key == "" || len(key) > 128 ||
				len(value) > scriptStoreBytes || strings.ContainsRune(key+value, 0) {
				return false
			}
			values[key] = value
			return true
		},
	})

	client := func(method string) func(goja.FunctionCall) goja.Value {
		return func(call goja.FunctionCall) goja.Value {
			var target string
			var rawBody any
			headers := map[string]string{}
			timeout := 5 * time.Second
			if object, isObject := call.Argument(0).(*goja.Object); isObject {
				if value := object.Get("url"); value != nil && !goja.IsUndefined(value) {
					target = value.String()
				}
				if value := object.Get("body"); value != nil && !goja.IsUndefined(value) {
					rawBody = value.Export()
				}
				if value := object.Get("headers"); value != nil && !goja.IsUndefined(value) {
					if headerObject, ok := value.(*goja.Object); ok {
						for _, name := range headerObject.Keys() {
							headers[name] = headerObject.Get(name).String()
						}
					}
				}
				if value := object.Get("timeout"); value != nil && !goja.IsUndefined(value) && !goja.IsNull(value) {
					timeout = scriptNumberOption(value, time.Second, timeout)
				}
				if value := object.Get("timeout_ms"); value != nil && !goja.IsUndefined(value) && !goja.IsNull(value) {
					timeout = scriptNumberOption(value, time.Millisecond, timeout)
				}
			} else {
				target = call.Argument(0).String()
			}
			var body string
			bodyIsJSON := false
			switch value := rawBody.(type) {
			case nil:
			case string:
				body = value
			default:
				encoded, err := json.Marshal(value)
				if err != nil {
					panic(vm.NewTypeError("body is not JSON-marshalable: " + err.Error()))
				}
				body = string(encoded)
				bodyIsJSON = true
			}
			if timeout > scriptTimeout {
				timeout = scriptTimeout
			}
			var data string
			status := 0
			truncated := false
			responseHeaders := map[string]string{}
			var requestErr error
			if state.runtime.httpClient != nil {
				data, status, responseHeaders, truncated, requestErr = state.runtime.httpClient.do(ctx, method, target, body, headers, bodyIsJSON, timeout)
			} else {
				requestErr = errHTTPUnavailable
			}
			var errorValue goja.Value = goja.Null()
			if requestErr != nil {
				errorValue = vm.ToValue(requestErr.Error())
			}
			response := map[string]any{"status": status, "headers": responseHeaders, "truncated": truncated}
			if callback, callbackOK := goja.AssertFunction(call.Argument(1)); callbackOK {
				result, callbackErr := callback(goja.Undefined(), errorValue, vm.ToValue(response), vm.ToValue(data))
				if callbackErr != nil {
					panic(callbackErr)
				}
				return result
			}
			response["data"] = data
			response["error"] = errorValue
			return vm.ToValue(response)
		}
	}
	httpClient := vm.NewObject()
	for _, method := range []string{"get", "post", "put", "patch", "delete", "head"} {
		httpMethod := strings.ToUpper(method)
		_ = httpClient.Set(httpMethod, client(httpMethod))
		_ = httpClient.Set(method, client(httpMethod))
	}
	vm.Set("$httpClient", httpClient)

	returnValue, err := vm.RunProgram(job.program)
	text, failure := scriptOutput(vm, returnValue, err)
	if parent.Err() != nil {
		text, failure = "", parent.Err().Error()
	} else if ctx.Err() != nil {
		text, failure = "", "timeout after "+scriptRunTimeout.String()
	}
	if text == "" {
		text = strings.TrimSpace(output.String())
	} else {
		text = output.String() + text
	}
	run := scriptRun{
		ScriptID: job.ID, FlowID: event.ID, CreatedAt: time.Now().UnixMilli(),
		OK: failure == "", Result: text, Error: failure,
	}
	recordCtx, finish := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer finish()
	if !run.OK {
		return nil, state.db.record(recordCtx, run, nil)
	}
	return doneValue, state.db.record(recordCtx, run, values)
}

func flattenHeaders(headers map[string]string) map[string]string {
	flat := make(map[string]string, len(headers))
	for name, value := range headers {
		flat[name] = value
	}
	return flat
}
