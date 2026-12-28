package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func testSecret(t *testing.T) string {
	t.Helper()
	data := make([]byte, 24)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(data)
}

func TestConfigAndPublicSettings(t *testing.T) {
	secret := testSecret(t)
	marker := testSecret(t)[:32]
	options := map[string]any{
		"enabled": "0", "port": "18090", "auth_enabled": "1", "panel_key": secret,
		"capture_enabled": "0", "proxy_port": "28180", "lan_interface": "br-lan",
		"db_type": "sqlite", "db_path": "/tmp/test.sqlite", "retention_days": "100",
		"pg_secret": secret, "future_setting": secret, "save_id": marker,
	}
	settings := publicSettings(options)
	if settings["has_panel_key"] != true || settings["has_pg_secret"] != true || strings.Contains(asJSON(settings), secret) ||
		strings.Contains(publicError(errors.New(secret)), secret) {
		t.Fatal("settings or errors disclosed a secret")
	}
	cfg, err := parseConfig(options)
	if err != nil || cfg.Enabled || cfg.CaptureEnabled || cfg.DB.Password != "" || !cfg.AuthEnabled ||
		cfg.MCPToken != secret || cfg.Days != 100 || cfg.ProxyPort != "28180" || cfg.LANInterface != "br-lan" {
		t.Fatal("unexpected active settings", err)
	}
	if settings["capture_enabled"] != "0" || settings["proxy_port"] != "28180" || settings["lan_interface"] != "br-lan" {
		t.Fatal("capture settings were not published safely")
	}
	if settings["save_id"] != marker || cfg.SaveID != marker {
		t.Fatal("save identifier missing")
	}
	for _, malformed := range []any{nil, secret, strings.Repeat("x", 32)} {
		options["save_id"] = malformed
		if publicSettings(options)["save_id"] != "" || saveID(options) != "" {
			t.Fatal("invalid save identifier exposed")
		}
	}
	for field, value := range map[string]string{
		"db_path": "/tmp/../file", "db_type": "other", "retention_days": "3651",
		"port": "65536", "proxy_port": "18090", "lan_interface": "bad iface",
		"capture_enabled": "2", "auth_enabled": "yes", "enabled": "true",
	} {
		original := options[field]
		options[field] = value
		if _, err := parseConfig(options); err == nil {
			t.Errorf("accepted invalid %s", field)
		}
		options[field] = original
	}
	options["db_type"], options["pg_host"], options["pg_port"] = "postgres", "db.example", "5432"
	options["pg_user"], options["pg_dbname"] = "test", "test"
	if _, err := parseConfig(options); err == nil {
		t.Fatal("missing TLS policy accepted")
	}
	options["pg_sslmode"] = "verify-full"
	cfg, err = parseConfig(options)
	if err != nil || cfg.DB.Password != secret || cfg.DB.Path != "" {
		t.Fatal("invalid PostgreSQL configuration", err)
	}
	options["panel_key"] = ""
	options["mcp_token"] = secret
	settings = publicSettings(options)
	if settings["has_mcp_token"] != true || settings["has_panel_key"] != false || strings.Contains(asJSON(settings), secret) {
		t.Fatal("mcp_token alias was not published safely")
	}
	cfg, err = parseConfig(options)
	if err != nil || cfg.MCPToken != secret || !cfg.AuthEnabled {
		t.Fatal("mcp_token alias was not accepted", err)
	}
}

func TestSecureAuthDefaultsAndMissingToken(t *testing.T) {
	options := map[string]any{
		"enabled": "1", "capture_enabled": "0", "port": "18090", "proxy_port": "28180",
		"lan_interface": "br-lan", "retention_days": "100", "db_type": "sqlite", "db_path": "/tmp/test.sqlite",
	}
	cfg, err := parseConfig(options)
	if err != nil || !cfg.AuthEnabled || cfg.MCPToken != "" {
		t.Fatalf("missing auth_enabled must default to enabled: %+v %v", cfg, err)
	}
	if publicSettings(options)["auth_enabled"] != "1" {
		t.Fatal("missing auth_enabled was not published as enabled")
	}
	options["auth_enabled"] = "0"
	cfg, err = parseConfig(options)
	if err != nil || cfg.AuthEnabled || publicSettings(options)["auth_enabled"] != "0" {
		t.Fatalf("explicit auth_enabled=0 was not honored: %+v %v", cfg, err)
	}
	options["auth_enabled"] = "1"
	cfg, err = parseConfig(options)
	if err != nil || !cfg.AuthEnabled || cfg.MCPToken != "" {
		t.Fatalf("auth without token must remain startable: %+v %v", cfg, err)
	}
	options["panel_key"] = "short-token"
	cfg, err = parseConfig(options)
	if err != nil || cfg.MCPToken != "short-token" {
		t.Fatalf("short configured token should be parsed and denied at auth time: %+v %v", cfg, err)
	}
}

func TestDomainPresetsConfig(t *testing.T) {
	options := map[string]any{
		"enabled": "0", "capture_enabled": "0", "port": "18090", "proxy_port": "28180",
		"lan_interface": "br-lan", "retention_days": "100", "db_type": "sqlite", "db_path": "/tmp/test.sqlite",
	}
	if domainPresets(options) != defaultDomainPresets ||
		publicSettings(options)["domain_presets"] != defaultDomainPresets {
		t.Fatal("missing domain_presets must publish the public example defaults")
	}
	cfg, err := parseConfig(options)
	if err != nil || cfg.DomainPresets != defaultDomainPresets {
		t.Fatalf("missing domain_presets was not parsed: %+v %v", cfg, err)
	}
	options["domain_presets"] = ""
	if domainPresets(options) != "" || publicSettings(options)["domain_presets"] != "" {
		t.Fatal("explicitly cleared presets must remain empty")
	}
	options["domain_presets"] = " Example.COM, *.Sub.Example.com,example.com, bad value,3.cn "
	if got := domainPresets(options); got != "example.com,*.sub.example.com,3.cn" {
		t.Fatalf("unexpected normalized presets: %q", got)
	}
	options["domain_presets"] = "not-a-domain"
	if got := domainPresets(options); got != "" {
		t.Fatalf("invalid presets should be ignored, got %q", got)
	}
}

func TestCaptureToggleReloadsWithoutRestart(t *testing.T) {
	state := testEngine(t)
	service := &app{state: state, instance: "same-instance"}
	current := config{Enabled: true, CaptureEnabled: false, Port: "18090", ProxyPort: "28180",
		LANInterface: "br-lan", Days: 100, Revision: "first"}
	service.settings.Store(&current)
	next := current
	next.CaptureEnabled, next.Revision = true, "second"
	version := state.version
	service.applyConfig(next)
	status, err := service.call(context.Background(), request{Action: "get_status"})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := status.(map[string]any)
	if snapshot["capture_enabled"] != true || snapshot["restart_required"] != false ||
		snapshot["instance_id"] != "same-instance" || snapshot["config_revision"] != "second" ||
		state.version != version+1 || state.paused {
		t.Fatalf("capture toggle did not hot-reload cleanly: %#v state=%d", snapshot, state.version)
	}
}

func TestReloadStatusSnapshot(t *testing.T) {
	service := &app{state: testEngine(t), instance: "first"}
	current := config{Enabled: true, Port: "18090", Days: 100, Revision: "first", DB: sqliteConfig(t)}
	service.settings.Store(&current)
	next := current
	next.SaveID, next.Revision = testSecret(t)[:32], "second"
	next.DB = databaseConfig{Kind: "postgres", Password: testSecret(t)}
	next.AuthEnabled, next.MCPToken, next.Days = true, testSecret(t), 21
	service.applyConfig(next)
	status, err := service.call(context.Background(), request{Action: "get_status"})
	if err != nil {
		t.Fatal(err)
	}
	statusMap := status.(map[string]any)
	encoded, _ := json.Marshal(statusMap)
	if statusMap["save_id"] != next.SaveID || statusMap["instance_id"] != service.instance || statusMap["config_revision"] != next.Revision ||
		statusMap["retention_days"] != next.Days || statusMap["auth_enabled"] != true ||
		statusMap["db_type"] != current.DB.Kind || statusMap["restart_required"] != true {
		t.Fatal("status did not distinguish applied and pending configuration")
	}
	for _, private := range []string{current.DB.Path, next.DB.Password, next.MCPToken} {
		if strings.Contains(string(encoded), private) {
			t.Fatal("status exposed a private setting")
		}
	}
}

func TestLoopbackMCPAndClosedPanel(t *testing.T) {
	service := &app{state: testEngine(t)}
	current := config{Enabled: true, AuthEnabled: false, Port: "18090", Days: 100}
	service.settings.Store(&current)
	handler := service.handler()
	mcpBody := map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": map[string]any{},
	}
	if response := postJSON(handler, "/mcp", mcpBody); response.Code != http.StatusOK ||
		!strings.Contains(response.Body.String(), "list_devices") {
		t.Fatalf("MCP should be open when auth is disabled: %d %s", response.Code, response.Body.String())
	}
	for _, path := range []string{"/", "/api", "/ca.pem", "/capture-desk.js", "/capture-desk.css"} {
		incoming := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18090"+path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, incoming)
		if response.Code != http.StatusNotFound {
			t.Fatalf("closed panel path %s returned %d", path, response.Code)
		}
	}
	if response := postJSON(handler, "/api", request{Action: "get_status"}); response.Code != http.StatusNotFound {
		t.Fatalf("closed API returned %d", response.Code)
	}

	next := current
	next.Days, next.AuthEnabled, next.MCPToken, next.Port = 14, true, testSecret(t), "18091"
	service.applyConfig(next)
	if !service.settings.Load().RestartRequired || service.settings.Load().Port != current.Port || service.settings.Load().Days != 14 {
		t.Fatal("reload did not distinguish live and pending settings")
	}

	mcpCall := func(authorization string) *httptest.ResponseRecorder {
		incoming := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18090/mcp", strings.NewReader(asJSON(mcpBody)))
		incoming.Header.Set("Content-Type", "application/json")
		incoming.Header.Set("Accept", "application/json, text/event-stream")
		if authorization != "" {
			incoming.Header.Set("Authorization", authorization)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, incoming)
		return response
	}
	if response := mcpCall(""); response.Code != http.StatusUnauthorized {
		t.Fatalf("MCP accepted missing token: %d", response.Code)
	}
	if response := mcpCall("Bearer wrong-token"); response.Code != http.StatusUnauthorized {
		t.Fatalf("MCP accepted wrong token: %d", response.Code)
	}
	if response := mcpCall("Bearer " + next.MCPToken); response.Code != http.StatusOK ||
		!strings.Contains(response.Body.String(), "list_devices") {
		t.Fatalf("MCP rejected valid token: %d %s", response.Code, response.Body.String())
	}
	bearerPanel := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18090/", nil)
	bearerPanel.Header.Set("Authorization", "Bearer "+next.MCPToken)
	bearerResponse := httptest.NewRecorder()
	handler.ServeHTTP(bearerResponse, bearerPanel)
	if bearerResponse.Code != http.StatusNotFound {
		t.Fatalf("closed panel returned %d for a bearer request", bearerResponse.Code)
	}
	service.applyConfig(current)
	if service.settings.Load().RestartRequired {
		t.Fatal("reverting pending changes failed")
	}
}

func TestMCPDeniesMissingTokenAndUniform401(t *testing.T) {
	service := &app{state: testEngine(t)}
	service.settings.Store(&config{Enabled: true, AuthEnabled: true, Port: "18090", Days: 100})
	handler := service.handler()
	request := func(authorization, cookie string) *httptest.ResponseRecorder {
		incoming := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18090/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
		incoming.Header.Set("Content-Type", "application/json")
		incoming.Header.Set("Accept", "application/json, text/event-stream")
		if authorization != "" {
			incoming.Header.Set("Authorization", authorization)
		}
		if cookie != "" {
			incoming.Header.Set("Cookie", cookie)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, incoming)
		return response
	}
	missing := request("", "")
	wrong := request("Bearer attacker-supplied-token", "")
	bearerEmpty := request("Bearer ", "")
	const genericMCP401 = `{"error":"MCP bearer token required"}`
	for _, response := range []*httptest.ResponseRecorder{missing, wrong, bearerEmpty} {
		if response.Code != http.StatusUnauthorized || strings.TrimSpace(response.Body.String()) != genericMCP401 ||
			!strings.Contains(response.Header().Get("WWW-Authenticate"), "Bearer") ||
			strings.Contains(response.Body.String(), "attacker-supplied-token") {
			t.Fatalf("MCP 401 leaked state or was not generic: %q", response.Body.String())
		}
	}
	service.settings.Store(&config{Enabled: true, AuthEnabled: true, MCPToken: "short", Port: "18090", Days: 100})
	if response := request("Bearer short", ""); response.Code != http.StatusUnauthorized ||
		strings.TrimSpace(response.Body.String()) != genericMCP401 {
		t.Fatal("short MCP token was accepted or gave a distinguishable error")
	}
	token := testSecret(t)
	service.settings.Store(&config{Enabled: true, AuthEnabled: true, MCPToken: token, Port: "18090", Days: 100})
	if response := request("Bearer "+token, ""); response.Code != http.StatusOK ||
		!strings.Contains(response.Body.String(), "list_devices") {
		t.Fatalf("valid MCP token was rejected: %d %s", response.Code, response.Body.String())
	}
	for _, header := range []string{"Bearer " + token + "x", "Bearer wrong-token", "bearer wrong-token", "Bearer"} {
		response := request(header, "")
		if response.Code != http.StatusUnauthorized || strings.TrimSpace(response.Body.String()) != genericMCP401 ||
			strings.Contains(response.Body.String(), token) {
			t.Fatalf("wrong MCP token %q was accepted or leaked details: %d %s", header, response.Code, response.Body.String())
		}
	}
	if response := request("", "sysauth_http=0123456789abcdef0123456789abcdef"); response.Code != http.StatusUnauthorized {
		t.Fatal("LuCI session cookie unauthorized MCP")
	}
}

func sortedKeys(values map[string]map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func TestRPCSchemaMatchesACLAndSummariesHideSensitiveFields(t *testing.T) {
	aclPath := filepath.Join("..", "..", "luci-app-capture-manager", "root", "usr", "share", "rpcd", "acl.d", "luci-app-capture-manager.json")
	data, err := os.ReadFile(aclPath)
	if err != nil {
		t.Fatal("cannot read ACL file", err)
	}
	var acl map[string]struct {
		Read struct {
			Ubus map[string][]string `json:"ubus"`
		} `json:"read"`
		Write struct {
			Ubus map[string][]string `json:"ubus"`
		} `json:"write"`
	}
	if json.Unmarshal(data, &acl) != nil {
		t.Fatal("invalid ACL JSON")
	}
	group, ok := acl["luci-app-capture-manager"]
	if !ok {
		t.Fatal("ACL group missing")
	}
	readMethods := append([]string{}, group.Read.Ubus["capture-manager"]...)
	writeMethods := append([]string{}, group.Write.Ubus["capture-manager"]...)
	sort.Strings(readMethods)
	sort.Strings(writeMethods)
	if !reflect.DeepEqual(readMethods, sortedKeys(rpcReadSchema)) || !reflect.DeepEqual(writeMethods, sortedKeys(rpcWriteSchema)) {
		t.Fatalf("ACL and RPC schema diverged: read=%v write=%v", readMethods, writeMethods)
	}
	for _, method := range []string{"get_flow", "get_script", "list_script_runs_full", "lan_devices", "create_device", "apply"} {
		if _, ok := rpcReadSchema[method]; ok {
			t.Fatalf("sensitive or write method %s exposed in read schema", method)
		}
		if _, ok := rpcWriteSchema[method]; !ok {
			t.Fatalf("write method %s missing from write schema", method)
		}
	}
	if _, ok := rpcReadSchema["list_script_runs_full"]; ok {
		t.Fatal("full run details must not be readable with read ACL")
	}
	signature := rpcListSchema()
	if signature["get_flow"]["flow_id"] != 32 || signature["create_device"]["enabled"] != 8 ||
		signature["create_device"]["name"] != "String" {
		t.Fatalf("rpcd signature did not encode numeric and boolean policies: %#v", signature["create_device"])
	}

	const cookie = "session=synthetic-cookie"
	const body = "synthetic-response-body"
	flows := summarizeFlows(json.RawMessage(`{"flows":[{"id":1,"host":"demo.test","method":"GET","status":200,"request_headers":{"cookie":"` + cookie + `"},"response_body":"` + body + `","decrypted":true}]}`))
	flowJSON := asJSON(flows)
	if strings.Contains(flowJSON, cookie) || strings.Contains(flowJSON, body) || !strings.Contains(flowJSON, `"host":"demo.test"`) {
		t.Fatalf("flow summary leaked sensitive fields: %s", flowJSON)
	}
	const code = "synthetic-script-code"
	scripts := summarizeScripts(json.RawMessage(`{"scripts":[{"id":2,"name":"report","code":"` + code + `","enabled":true,"domains":["demo.test"]}]}`))
	scriptJSON := asJSON(scripts)
	if strings.Contains(scriptJSON, code) || !strings.Contains(scriptJSON, `"name":"report"`) {
		t.Fatalf("script summary leaked code: %s", scriptJSON)
	}
	const result = "synthetic-script-result"
	const failure = "synthetic-script-error"
	runs := summarizeRuns(json.RawMessage(`{"runs":[{"id":3,"script_id":2,"flow_id":1,"ok":false,"result":"` + result + `","error":"` + failure + `","created_at":1}]}`))
	runJSON := asJSON(runs)
	if strings.Contains(runJSON, result) || strings.Contains(runJSON, failure) || !strings.Contains(runJSON, `"script_id":2`) {
		t.Fatalf("run summary leaked result/error: %s", runJSON)
	}
}

func TestRevisionAndScriptSnapshot(t *testing.T) {
	state := testEngine(t)
	ctx := context.Background()
	entry, err := state.call(ctx, request{Action: "create_device", Name: stringPtr("fixture"), MACs: stringPtr("02:00:00:00:00:05")})
	if err != nil {
		t.Fatal(err)
	}
	deviceID := entry.(device).ID
	if event, err := state.fixture(ctx, deviceID, "demo.test"); err != nil || event.ID != 0 {
		t.Fatal("empty list matched", err)
	}
	job, err := state.call(ctx, request{Action: "create_script", Name: stringPtr("fixture"), Code: stringPtr(`(function(){ return "first"; })();`)})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := job.(script)
	revision := state.version
	for _, change := range []request{
		{Action: "update_device", DeviceID: deviceID, Domains: stringPtr("*.test")},
		{Action: "update_script", ScriptID: snapshot.ID, Code: stringPtr("const =")},
		{Action: "create_device", Name: stringPtr("other"), MACs: stringPtr("02:00:00:00:00:05")},
	} {
		if _, err := state.call(ctx, change); err == nil || state.version != revision {
			t.Fatal("invalid update changed revision", change.Action)
		}
	}
	change := request{Action: "update_device", DeviceID: deviceID, Domains: stringPtr("demo.test")}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := state.call(canceled, change); err == nil || state.version != revision || len(state.devices[deviceID].Domains) != 0 {
		t.Fatal("a canceled update changed published state")
	}
	if _, err := state.call(ctx, change); err != nil {
		t.Fatal(err)
	}
	if _, err := state.call(ctx, request{Action: "update_script", ScriptID: snapshot.ID, Code: stringPtr(`(function(){ return "second"; })();`)}); err != nil {
		t.Fatal(err)
	}
	if state.version != revision+2 {
		t.Fatal("successful edits did not advance the revision")
	}
	if event, err := state.fixture(ctx, deviceID, "child.demo.test"); err != nil || event.ID != 0 {
		t.Fatal("subdomain matched", err)
	}
	event, err := state.fixture(ctx, deviceID, "demo.test")
	if err != nil || event.ID == 0 {
		t.Fatal("updated domain did not match", err)
	}
	if err := state.run(ctx, snapshot, event); err != nil {
		t.Fatal(err)
	}
	runs, err := state.db.runs(ctx, snapshot.ID, 10)
	if err != nil || len(runs) != 2 || runs[0].Result != "first" || runs[1].Result != "second" {
		t.Fatal("stored snapshot was changed", err)
	}
}
