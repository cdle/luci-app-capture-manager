package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func sqliteConfig(t *testing.T) databaseConfig {
	t.Helper()
	// macOS may point TMPDIR at a network volume. WAL needs local file locks.
	if runtime.GOOS == "darwin" {
		dir, err := os.MkdirTemp("/tmp", "cm-sqlite-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		return databaseConfig{Kind: "sqlite", Path: filepath.Join(dir, "test.sqlite")}
	}
	return databaseConfig{Kind: "sqlite", Path: filepath.Join(t.TempDir(), "test.sqlite")}
}

func testEngine(t *testing.T) *engine {
	t.Helper()
	state, err := newEngine(context.Background(), sqliteConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { state.db.Close() })
	return state
}

func TestFixtureOnlyMatchesConfiguredTestDomain(t *testing.T) {
	state := testEngine(t)
	ctx := context.Background()
	deviceValue, err := state.call(ctx, request{Action: "create_device", Name: stringPtr("phone"), MACs: stringPtr("aa:bb:cc:dd:ee:01"), Domains: stringPtr("demo.test"), Enabled: boolPtr(true)})
	if err != nil {
		t.Fatal(err)
	}
	item := deviceValue.(device)
	accepted, err := state.fixture(ctx, item.ID, "demo.test")
	if err != nil || accepted.ID == 0 {
		t.Fatalf("expected configured domain to be accepted: %#v, %v", accepted, err)
	}
	rejected, err := state.fixture(ctx, item.ID, "other.test")
	if err != nil || rejected.ID != 0 {
		t.Fatalf("expected non-listed domain to be rejected: %#v, %v", rejected, err)
	}
	flows, err := state.db.flows(ctx, request{Limit: 10})
	if err != nil || len(flows) != 1 || flows[0].Host != "demo.test" || !flows[0].Fixture {
		t.Fatalf("unexpected stored flows: %#v, %v", flows, err)
	}
}

func TestDiagnosticScriptReportsToLocalHTTPAndPersistsSuccessfulWrites(t *testing.T) {
	state := testEngine(t)
	ctx := context.Background()
	baseURL, received := startReportReceiver(t, 0)
	deviceValue, err := state.call(ctx, request{Action: "create_device", Name: stringPtr("phone"), MACs: stringPtr("02:00:00:00:00:02"), Domains: stringPtr("demo.test"), Enabled: boolPtr(true)})
	if err != nil {
		t.Fatal(err)
	}
	code := fmt.Sprintf(`(function(){ $persistentStore.write("ok", "state"); return $httpClient.post({url: %q, body: {kind: "synthetic", host: flow.host}}, (err, res, data) => { if (err) throw Error(err); return JSON.parse(data).ok ? "reported" : "failed"; }); })();`, baseURL+"/report")
	scriptValue, err := state.call(ctx, request{Action: "create_script", Name: stringPtr("report"), Code: &code,
		Enabled: boolPtr(true)})
	if err != nil {
		t.Fatal(err)
	}
	item := deviceValue.(device)
	job := scriptValue.(script)
	if _, err := state.fixture(ctx, item.ID, "demo.test"); err != nil {
		t.Fatal(err)
	}
	report := awaitReport(t, received)
	var payload map[string]any
	if report.Method != "POST" || report.Path != "/report" || json.Unmarshal(report.Body, &payload) != nil ||
		payload["kind"] != "synthetic" || payload["host"] != "demo.test" {
		t.Fatalf("unexpected local HTTP report: %+v body=%s", report, report.Body)
	}
	runs, err := state.db.runs(ctx, job.ID, 10)
	if err != nil || len(runs) != 1 || !runs[0].OK || runs[0].Result != "reported" || runs[0].Error != "" {
		t.Fatalf("unexpected script runs: %#v, %v", runs, err)
	}
	value, err := state.db.readValue(ctx, job.ID, "state")
	if err != nil || value != "ok" {
		t.Fatalf("unexpected persistent value: %q, %v", value, err)
	}
}

func TestFailedScriptDoesNotCommitPersistentWrites(t *testing.T) {
	state := testEngine(t)
	ctx := context.Background()
	deviceValue, err := state.call(ctx, request{Action: "create_device", Name: stringPtr("phone"), MACs: stringPtr("02:00:00:00:00:03"), Domains: stringPtr("demo.test"), Enabled: boolPtr(true)})
	if err != nil {
		t.Fatal(err)
	}
	scriptValue, err := state.call(ctx, request{Action: "create_script", Name: stringPtr("failed"), Code: stringPtr(`$persistentStore.write("no", "state"); throw new Error("stop");`), Enabled: boolPtr(true)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := state.fixture(ctx, deviceValue.(device).ID, "demo.test"); err != nil {
		t.Fatal(err)
	}
	runs, err := state.db.runs(ctx, scriptValue.(script).ID, 10)
	if err != nil || len(runs) != 1 || runs[0].OK {
		t.Fatalf("unexpected failed script run: %#v, %v", runs, err)
	}
	value, err := state.db.readValue(ctx, scriptValue.(script).ID, "state")
	if err != nil || value != "" {
		t.Fatalf("failed script wrote persistent state: %q, %v", value, err)
	}
}

func stringPtr(value string) *string { return &value }

func boolPtr(value bool) *bool { return &value }

func TestDeviceNoteAndUnsupportedCIDR(t *testing.T) {
	state := testEngine(t)
	ctx := context.Background()
	created, err := state.call(ctx, request{Action: "create_device", Name: stringPtr("noted"),
		Note: stringPtr("desk phone"), MACs: stringPtr("aa:bb:cc:dd:ee:01"), Domains: stringPtr("api.example.test")})
	if err != nil {
		t.Fatal(err)
	}
	item := created.(device)
	if item.Note != "desk phone" {
		t.Fatalf("note missing: %+v", item)
	}
	updated, err := state.call(ctx, request{Action: "update_device", DeviceID: item.ID, Note: stringPtr("updated")})
	if err != nil || updated.(device).Note != "updated" {
		t.Fatalf("note update failed: %+v %v", updated, err)
	}
	if _, err := state.call(ctx, request{Action: "update_device", DeviceID: item.ID, CIDRs: stringPtr("192.0.2.0/24")}); err == nil {
		t.Fatal("unsupported CIDR capture was accepted")
	}
	if _, err := state.call(ctx, request{Action: "update_device", DeviceID: item.ID, CIDRs: stringPtr("")}); err != nil {
		t.Fatal("empty CIDR clear should be accepted for migration clients", err)
	}
}

func TestScriptSuffixFilterMatchesSubdomains(t *testing.T) {
	state := testEngine(t)
	ctx := context.Background()
	created, err := state.call(ctx, request{Action: "create_device", Name: stringPtr("suffix"),
		MACs: stringPtr("02:00:00:00:00:02"), Domains: stringPtr("*.demo.example")})
	if err != nil {
		t.Fatal(err)
	}
	job, err := state.call(ctx, request{Action: "create_script", Name: stringPtr("suffix-filter"),
		Code: stringPtr(`(function(){ return "matched"; })();`), Domains: stringPtr("demo.example"), DeviceIDs: stringPtr("")})
	if err != nil {
		t.Fatal(err)
	}
	deviceID := created.(device).ID
	event := flow{ID: 1, DeviceID: deviceID, Host: "api.demo.example", CreatedAt: time.Now().UnixMilli(),
		RequestHeaders: map[string]string{}, ResponseHeaders: map[string]string{}}
	state.applyScripts(ctx, event)
	runs, err := state.db.runs(ctx, job.(script).ID, 10)
	if err != nil || len(runs) != 1 || !runs[0].OK {
		t.Fatalf("suffix script filter did not run: %+v %v", runs, err)
	}
}
