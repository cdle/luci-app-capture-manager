package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func postgresConfig(t *testing.T) databaseConfig {
	t.Helper()
	port := os.Getenv("CM_TEST_PG_PORT")
	if port == "" {
		t.Skip("set CM_TEST_PG_PORT for a disposable local PostgreSQL server")
	}
	if !validPort(port) {
		t.Fatal("invalid test port")
	}
	// Never use a pre-existing database for fixtures or retention tests.
	admin, err := sql.Open("postgres", "host=127.0.0.1 user=postgres dbname=postgres port="+port+" sslmode=disable connect_timeout=4")
	if err != nil {
		t.Fatal("cannot open test server")
	}
	t.Cleanup(func() { admin.Close() })
	name := fmt.Sprintf("cm_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal("cannot create isolated PostgreSQL test database")
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + name); err != nil {
			t.Error("cannot remove test database", name)
		}
	})
	return databaseConfig{Kind: "postgres", Host: "127.0.0.1", Port: port, Database: name,
		User: "postgres", SSLMode: "disable", Password: os.Getenv("PGPASSWORD")}
}

func postJSON(handler http.Handler, path string, body any) *httptest.ResponseRecorder {
	incoming := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18090"+path, strings.NewReader(asJSON(body)))
	incoming.Header.Set("Content-Type", "application/json")
	incoming.Header.Set("Accept", "application/json, text/event-stream")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, incoming)
	return response
}

func checkQueries(t *testing.T, state *engine, event flow) {
	t.Helper()
	service := &app{state: state}
	service.settings.Store(&config{Enabled: true, Port: "18090", Days: 100})
	handler := service.handler()
	queries, queryErr := state.call(context.Background(), request{Action: "search_flows", DeviceID: event.DeviceID, Host: "DEMO.test."})
	page, ok := queries.(map[string]any)
	flows, flowsOK := page["flows"].([]flow)
	if queryErr != nil || !ok || !flowsOK || len(flows) != 1 ||
		flows[0].ID != event.ID || flows[0].Host != event.Host {
		t.Fatal("panel did not return the stored fixture")
	}
	stored := flows[0]
	if stored.Method != "POST" || stored.Path != "/fixture" || stored.Status != 200 || !stored.Decrypted || !stored.Fixture ||
		stored.RequestBody != "fixture-request" || stored.ResponseBody != "fixture-response" ||
		stored.RequestHeaders["authorization"] != "secret-auth" {
		t.Fatalf("flow columns were not persisted: %+v", stored)
	}
	response := postJSON(handler, "/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "get_flow", "arguments": map[string]int64{"flow_id": event.ID}},
	})
	var reply struct {
		Result struct {
			IsError bool
			Content []struct{ Text string }
		}
	}
	var result flow
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &reply) != nil || reply.Result.IsError ||
		len(reply.Result.Content) != 1 || json.Unmarshal([]byte(reply.Result.Content[0].Text), &result) != nil ||
		result.ID != event.ID || result.Host != event.Host {
		t.Fatal("MCP did not return the stored fixture")
	}
	if result.Method != event.Method || result.Path != event.Path || result.Status != event.Status ||
		result.ResponseBody != event.ResponseBody || !result.Decrypted {
		t.Fatal("MCP flow fields did not round-trip")
	}
}

func TestScriptRunErrorMigration(test *testing.T) {
	ctx := context.Background()
	config := sqliteConfig(test)
	legacy, err := sql.Open("sqlite", config.Path)
	if err != nil {
		test.Fatal(err)
	}
	_, err = legacy.ExecContext(ctx, `CREATE TABLE script_runs (
		id INTEGER PRIMARY KEY, script_id BIGINT NOT NULL, flow_id BIGINT NOT NULL,
		ok BOOLEAN NOT NULL, result TEXT NOT NULL, created_at BIGINT NOT NULL
	); INSERT INTO script_runs VALUES (1, 2, 3, FALSE, 'legacy failure', 100);`)
	legacy.Close()
	if err != nil {
		test.Fatal(err)
	}
	store, err := openStore(ctx, config)
	if err != nil {
		test.Fatal(err)
	}
	err = store.record(ctx, scriptRun{ScriptID: 2, FlowID: 4, Result: "note", Error: "stop", CreatedAt: 200}, nil)
	store.Close()
	if err != nil {
		test.Fatal(err)
	}
	reopened, err := openStore(ctx, config)
	if err != nil {
		test.Fatal(err)
	}
	defer reopened.Close()
	runs, err := reopened.runs(ctx, 2, 3)
	if err != nil || len(runs) != 2 || runs[0].Result != "note" || runs[0].Error != "stop" ||
		runs[1].Result != "legacy failure" || runs[1].Error != "" {
		test.Fatalf("unexpected migrated history: %+v, %v", runs, err)
	}
}

func TestStorage(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { exerciseStore(t, sqliteConfig(t)) })
	t.Run("postgres", func(t *testing.T) { exerciseStore(t, postgresConfig(t)) })
}

func exerciseStore(t *testing.T, cfg databaseConfig) {
	t.Helper()
	ctx := context.Background()
	state, err := newEngine(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer state.db.Close()
	entry, err := state.call(ctx, request{Action: "create_device", Name: stringPtr("fixture"), MACs: stringPtr("02:00:00:00:00:04"), Domains: stringPtr("DEMO.test.,demo.test")})
	if err != nil {
		t.Fatal(err)
	}
	item := entry.(device)
	if len(item.Domains) != 1 || item.Domains[0] != "demo.test" {
		t.Fatal("domain normalization failed")
	}
	baseURL, received := startReportReceiver(t, 0)
	code := fmt.Sprintf(`
		(function(){
			$persistentStore.write("stored", "check");
			return $httpClient.post({url: %q, body: flow.host}, (err, response, data) => {
				if (err || response.status !== 200) throw Error("report:" + (err || response.status));
				return JSON.parse(data).received;
			});
		})();`, baseURL+"/report")
	job, err := state.call(ctx, request{Action: "create_script", Name: stringPtr("unit"),
		DeviceIDs: stringPtr(fmt.Sprint(item.ID)), Code: &code})
	if err != nil {
		t.Fatal(err)
	}
	scriptID := job.(script).ID
	event, err := state.fixture(ctx, item.ID, "demo.test")
	if err != nil || event.ID == 0 {
		t.Fatal("fixture missing", err)
	}
	report := awaitReport(t, received)
	if report.Method != "POST" || report.Path != "/report" || string(report.Body) != "demo.test" {
		t.Fatalf("unexpected local HTTP report: %+v body=%q", report, report.Body)
	}
	runs, err := state.db.runs(ctx, scriptID, 10)
	if err != nil || len(runs) != 1 || !runs[0].OK || runs[0].Result != "9" || runs[0].FlowID != event.ID {
		t.Fatal("local HTTP report result missing", err)
	}
	old := flow{DeviceID: item.ID, Host: "expired.test", CreatedAt: time.Now().AddDate(0, 0, -101).UnixMilli(),
		RequestHeaders: map[string]string{}, ResponseHeaders: map[string]string{}}
	if err := state.db.insertFlow(ctx, &old); err != nil {
		t.Fatal(err)
	}
	if err := state.db.record(ctx, scriptRun{ScriptID: scriptID, FlowID: old.ID, CreatedAt: old.CreatedAt}, nil); err != nil {
		t.Fatal(err)
	}
	if err := state.db.prune(ctx, 0); err == nil {
		t.Fatal("invalid retention accepted")
	}
	if err := state.db.prune(ctx, 100); err != nil {
		t.Fatal(err)
	}
	if err := state.db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := newEngine(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.db.Close()
	if reopened.devices[item.ID].Name != "fixture" || reopened.scripts[scriptID].program == nil {
		t.Fatal("metadata missing after reopen")
	}
	flows, err := reopened.db.flows(ctx, request{})
	if err != nil || len(flows) != 1 || flows[0].ID != event.ID || flows[0].Host != event.Host {
		t.Fatal("wrong retained records", err)
	}
	runs, err = reopened.db.runs(ctx, scriptID, 10)
	if err != nil || len(runs) != 1 || runs[0].FlowID != event.ID {
		t.Fatal("wrong retained runs", err)
	}
	checkQueries(t, reopened, event)
	if value, err := reopened.db.readValue(ctx, scriptID, "check"); err != nil || value != "stored" {
		t.Fatal("script state was not persisted", err)
	}
	if _, err := reopened.call(ctx, request{Action: "delete_device", DeviceID: item.ID}); err == nil {
		t.Fatal("deletion would leave a dangling reference")
	}
	if _, err := reopened.call(ctx, request{Action: "delete_script", ScriptID: scriptID}); err != nil {
		t.Fatal(err)
	}
	if value, err := reopened.db.readValue(ctx, scriptID, "check"); err != nil || value != "" {
		t.Fatal("script state not removed", err)
	}
	if _, err := reopened.call(ctx, request{Action: "delete_device", DeviceID: item.ID}); err != nil {
		t.Fatal(err)
	}
}
