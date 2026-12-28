package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var testHost = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+(test|invalid|example)$`)

const testCookie = "pt_key=synthetic_test_cookie; pt_pin=synthetic_test_user"

type testReport struct {
	Method string
	Path   string
	Header http.Header
	Body   []byte
}

func startReportReceiver(t *testing.T, delay time.Duration) (string, <-chan testReport) {
	t.Helper()
	received := make(chan testReport, 16)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(request.Body, 2<<20))
		received <- testReport{Method: request.Method, Path: request.URL.Path, Header: request.Header.Clone(), Body: body}
		if delay > 0 {
			select {
			case <-request.Context().Done():
				return
			case <-time.After(delay):
			}
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(map[string]any{"ok": true, "received": len(body)})
	}))
	t.Cleanup(server.Close)
	return server.URL, received
}

func awaitReport(t *testing.T, received <-chan testReport) testReport {
	t.Helper()
	select {
	case report := <-received:
		return report
	case <-time.After(3 * time.Second):
		t.Fatal("local HTTP receiver did not receive the script request")
		return testReport{}
	}
}

func TestScriptRunOutput(test *testing.T) {
	state := testEngine(test)
	ctx := context.Background()
	for _, example := range []struct {
		name, code, result, failure string
	}{
		{"skip", `(function(){ return "skip: no change"; })();`, "skip: no change", ""},
		{"whitespace", `"  text\n";`, "  text\n", ""},
		{"false", `false;`, "false", ""},
		{"zero", `0;`, "0", ""},
		{"null", `null;`, "", ""},
		{"undefined", `(function(){})();`, "", ""},
		{"done", `(function(){ return $done("finished"); })();`, "finished", ""},
		{"log only", `log("note");`, "note", ""},
		{"log and return", `log("note"); "value";`, "note\nvalue", ""},
		{"exception", `throw Error("stop");`, "", "stop"},
		{"log and exception", `log("note"); throw Error("stop");`, "note", "stop"},
		{"conversion error", `({toString(){ throw Error("conversion"); }});`, "", "conversion"},
		{"unprintable exception", `throw {toString(){ throw Error("stop"); }};`, "", "script output conversion failed"},
	} {
		test.Run(example.name, func(test *testing.T) {
			created, err := state.call(ctx, request{Action: "create_script", Name: &example.name, Code: &example.code})
			if err != nil {
				test.Fatal(err)
			}
			job := created.(script)
			if err := state.run(ctx, job, flow{ID: 1, Fixture: true}); err != nil {
				test.Fatal(err)
			}
			runs, err := state.db.runs(ctx, job.ID, 2)
			if err != nil || len(runs) != 1 {
				test.Fatalf("expected one run, got %d: %v", len(runs), err)
			}
			run := runs[0]
			if run.OK != (example.failure == "") || run.Result != example.result ||
				(run.Error == "") != run.OK || !strings.Contains(run.Error, example.failure) {
				test.Fatalf("unexpected run: %+v", run)
			}
		})
	}
}

func TestScriptReportsRealFlowToLocalHTTPReceiver(test *testing.T) {
	state := testEngine(test)
	ctx := context.Background()
	baseURL, received := startReportReceiver(test, 0)
	deviceValue, err := state.call(ctx, request{Action: "create_device", Name: stringPtr("phone"),
		MACs: stringPtr("aa:bb:cc:dd:ee:01"), Domains: stringPtr("demo.test"), Enabled: boolPtr(true)})
	if err != nil {
		test.Fatal(err)
	}
	code := fmt.Sprintf(`
		(function(){
			$persistentStore.write("before", "stage");
			const payload = {
				kind: "synthetic",
				host: flow.host,
				path: flow.path,
				cookie: %q,
				authorization: "secret-auth"
			};
			$httpClient.post({
				url: %q,
				headers: {"X-Script": "lab-report"},
				body: payload,
				timeout_ms: 2000
			}, function(err, response, data) {
				if (err) throw new Error("report failed: " + err);
				if (response.status !== 200) throw new Error("unexpected status " + response.status);
				if (response.truncated !== false) throw new Error("unexpected truncation");
				$persistentStore.write("callback", "stage");
				return JSON.parse(data).ok;
			});
			return "reported";
		})();`, testCookie, baseURL+"/report")
	scriptValue, err := state.call(ctx, request{Action: "create_script", Name: stringPtr("report"),
		Code: &code, DeviceIDs: stringPtr(fmt.Sprint(deviceValue.(device).ID)),
		Domains: stringPtr("demo.test"), Enabled: boolPtr(true)})
	if err != nil {
		test.Fatal(err)
	}
	event, err := state.fixture(ctx, deviceValue.(device).ID, "demo.test")
	if err != nil || event.ID == 0 {
		test.Fatalf("fixture missing: %+v, %v", event, err)
	}
	runs, err := state.db.runs(ctx, scriptValue.(script).ID, 5)
	if err != nil || len(runs) != 1 || !runs[0].OK || runs[0].Result != "reported" ||
		runs[0].Error != "" || runs[0].FlowID != event.ID {
		test.Fatalf("unexpected script run: %+v, %v", runs, err)
	}
	report := awaitReport(test, received)
	if report.Method != http.MethodPost || report.Path != "/report" ||
		report.Header.Get("X-Script") != "lab-report" ||
		report.Header.Get("Content-Type") != "application/json" ||
		report.Header.Get("User-Agent") != "capture-manager-script/1.0" {
		test.Fatalf("unexpected HTTP report metadata: %+v headers=%v", report, report.Header)
	}
	var payload map[string]any
	if err := json.Unmarshal(report.Body, &payload); err != nil ||
		payload["kind"] != "synthetic" || payload["host"] != "demo.test" ||
		payload["path"] != "/fixture" || payload["cookie"] != testCookie ||
		payload["authorization"] != "secret-auth" {
		test.Fatalf("unexpected report body: %s (%v)", report.Body, err)
	}
	value, err := state.db.readValue(ctx, scriptValue.(script).ID, "stage")
	if err != nil || value != "callback" {
		test.Fatalf("persistent callback value = %q, %v", value, err)
	}
}

func TestScriptHTTPReportFailureIsRecorded(test *testing.T) {
	state := testEngine(test)
	ctx := context.Background()
	closedServer := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closedServer.URL
	closedServer.Close()
	deviceValue, err := state.call(ctx, request{Action: "create_device", Name: stringPtr("phone"),
		MACs: stringPtr("aa:bb:cc:dd:ee:01"), Domains: stringPtr("demo.test"), Enabled: boolPtr(true)})
	if err != nil {
		test.Fatal(err)
	}
	code := fmt.Sprintf(`
		(function(){
			$persistentStore.write("must-not-commit", "state");
			return $httpClient.post({url: %q, body: {kind: "synthetic"}, timeout_ms: 1000},
				function(err, response, data) {
					if (err) throw new Error("report failed: " + err);
					return "unexpected-success";
				});
		})();`, closedURL+"/report")
	scriptValue, err := state.call(ctx, request{Action: "create_script", Name: stringPtr("report-error"),
		Code: &code, DeviceIDs: stringPtr(fmt.Sprint(deviceValue.(device).ID)),
		Domains: stringPtr("demo.test"), Enabled: boolPtr(true)})
	if err != nil {
		test.Fatal(err)
	}
	if _, err := state.fixture(ctx, deviceValue.(device).ID, "demo.test"); err != nil {
		test.Fatal(err)
	}
	runs, err := state.db.runs(ctx, scriptValue.(script).ID, 5)
	if err != nil || len(runs) != 1 || runs[0].OK ||
		!strings.Contains(runs[0].Error, "report failed") ||
		!strings.Contains(runs[0].Error, "connection refused") {
		test.Fatalf("failed HTTP report was not recorded: %+v, %v", runs, err)
	}
	value, err := state.db.readValue(ctx, scriptValue.(script).ID, "state")
	if err != nil || value != "" {
		test.Fatalf("failed script committed persistent store: %q, %v", value, err)
	}
}

func TestScriptHTTPTimeoutUsesTimeoutMilliseconds(test *testing.T) {
	state := testEngine(test)
	ctx := context.Background()
	baseURL, received := startReportReceiver(test, time.Second)
	deviceValue, err := state.call(ctx, request{Action: "create_device", Name: stringPtr("phone"),
		MACs: stringPtr("aa:bb:cc:dd:ee:01"), Domains: stringPtr("demo.test"), Enabled: boolPtr(true)})
	if err != nil {
		test.Fatal(err)
	}
	code := fmt.Sprintf(`
		(function(){
			$persistentStore.write("must-not-commit", "state");
			return $httpClient.post({url: %q, body: {kind: "synthetic"}, timeout_ms: 80},
				function(err, response, data) {
					if (err) throw new Error("report failed: " + err);
					return "unexpected-success";
				});
		})();`, baseURL+"/slow")
	scriptValue, err := state.call(ctx, request{Action: "create_script", Name: stringPtr("report-timeout"),
		Code: &code, DeviceIDs: stringPtr(fmt.Sprint(deviceValue.(device).ID)),
		Domains: stringPtr("demo.test"), Enabled: boolPtr(true)})
	if err != nil {
		test.Fatal(err)
	}
	start := time.Now()
	if _, err := state.fixture(ctx, deviceValue.(device).ID, "demo.test"); err != nil {
		test.Fatal(err)
	}
	elapsed := time.Since(start)
	if elapsed >= 700*time.Millisecond {
		test.Fatalf("timeout_ms was not applied: elapsed=%s", elapsed)
	}
	_ = awaitReport(test, received)
	runs, err := state.db.runs(ctx, scriptValue.(script).ID, 5)
	if err != nil || len(runs) != 1 || runs[0].OK || !strings.Contains(runs[0].Error, "timed out") {
		test.Fatalf("timeout was not recorded: %+v, %v", runs, err)
	}
	value, err := state.db.readValue(ctx, scriptValue.(script).ID, "state")
	if err != nil || value != "" {
		test.Fatalf("timed-out script committed persistent store: %q, %v", value, err)
	}
}

func TestScriptHTTPWithoutCallbackReturnsResultObject(test *testing.T) {
	state := testEngine(test)
	ctx := context.Background()
	baseURL, received := startReportReceiver(test, 0)
	code := fmt.Sprintf(`
		(function(){
			const response = $httpClient.get({url: %q, timeout_ms: 1000});
			return JSON.stringify({
				status: response.status,
				ok: JSON.parse(response.data).ok,
				error: response.error,
				truncated: response.truncated
			});
		})();`, baseURL+"/stateless")
	job, err := state.call(ctx, request{Action: "create_script", Name: stringPtr("stateless"), Code: &code})
	if err != nil {
		test.Fatal(err)
	}
	if err := state.run(ctx, job.(script), flow{ID: 1, Host: "demo.test"}); err != nil {
		test.Fatal(err)
	}
	_ = awaitReport(test, received)
	runs, err := state.db.runs(ctx, job.(script).ID, 2)
	if err != nil || len(runs) != 1 || !runs[0].OK ||
		runs[0].Result != `{"status":200,"ok":true,"error":null,"truncated":false}` {
		test.Fatalf("unexpected callback-less HTTP result: %+v, %v", runs, err)
	}
}

func TestCancelledScriptRunRecorded(test *testing.T) {
	state := testEngine(test)
	ctx := context.Background()
	created, err := state.call(ctx, request{Action: "create_script", Name: stringPtr("cancelled"), Code: stringPtr(`"finished";`)})
	if err != nil {
		test.Fatal(err)
	}
	job := created.(script)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := state.run(cancelled, job, flow{ID: 1, Fixture: true}); err != nil {
		test.Fatal(err)
	}
	runs, err := state.db.runs(ctx, job.ID, 2)
	if err != nil || len(runs) != 1 || runs[0].OK || runs[0].Result != "" || runs[0].Error != context.Canceled.Error() {
		test.Fatalf("unexpected cancellation record: %+v, %v", runs, err)
	}
}

func (state *engine) fixture(ctx context.Context, deviceID int64, domain string) (flow, error) {
	host := canonical(domain)
	state.mu.RLock()
	item := state.devices[deviceID]
	accepted := !state.paused && item.Enabled && testHost.MatchString(host) && slices.Contains(item.Domains, host)
	scripts := ordered(state.scripts)
	state.mu.RUnlock()
	if !accepted {
		return flow{}, nil
	}
	event := flow{DeviceID: item.ID, Host: host, CreatedAt: time.Now().UnixMilli(), Method: "POST",
		Path: "/fixture", Status: 200, RequestBody: "fixture-request", ResponseBody: "fixture-response",
		Fixture: true, Decrypted: true,
		RequestHeaders:  map[string]string{"x-fixture": "true", "authorization": "secret-auth", "cookie": testCookie},
		ResponseHeaders: map[string]string{"x-fixture": "true"}}
	if err := state.db.insertFlow(ctx, &event); err != nil {
		return flow{}, err
	}
	for _, job := range scripts {
		if !job.Enabled || (len(job.DeviceIDs) > 0 && !slices.Contains(job.DeviceIDs, item.ID)) ||
			(len(job.Domains) > 0 && !slices.Contains(job.Domains, host)) {
			continue
		}
		if err := state.run(ctx, job, event); err != nil {
			return flow{}, err
		}
	}
	return event, nil
}
