package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	postgresCAPath = "/etc/capture-manager/postgres-ca.pem"
	captureDir     = "/etc/capture-manager"
	captureCert    = captureDir + "/ca.pem"
	captureKey     = captureDir + "/ca.key"
	captureLog     = "/var/log/capture-manager/proxy.log"
	adminDir       = "/var/run/capture-manager"
	adminSocket    = adminDir + "/control.sock"
	heartbeatPath  = adminDir + "/heartbeat"
	guardReadyPath = adminDir + "/guard.ready"
	maxPayload     = 128 << 10

	defaultDomainPresets = ""
)

type config struct {
	DB              databaseConfig
	Enabled         bool
	CaptureEnabled  bool
	Port            string
	ProxyPort       string
	LANInterface    string
	Days            int
	AuthEnabled     bool
	MCPToken        string
	DomainPresets   string
	Revision        string
	SaveID          string
	RestartRequired bool
}

func validPort(value string) bool {
	port, err := strconv.ParseUint(value, 10, 16)
	return err == nil && port > 0 && strconv.FormatUint(port, 10) == value
}

func readOptions() (map[string]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "/bin/ubus", "call", "uci", "get", `{"config":"capture-manager","section":"main"}`).Output()
	var response struct {
		Values map[string]any `json:"values"`
	}
	if err != nil || json.Unmarshal(data, &response) != nil {
		return nil, errors.New("UCI unavailable")
	}
	return response.Values, nil
}

func readConfig() (config, error) {
	options, err := readOptions()
	if err != nil {
		return config{}, err
	}
	cfg, err := parseConfig(options)
	if err == nil {
		cfg.Revision = strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	return cfg, err
}

func saveID(options map[string]any) string {
	value, _ := options["save_id"].(string)
	if len(value) == 32 {
		if _, err := hex.DecodeString(value); err == nil {
			return value
		}
	}
	return ""
}

// normalizeDomainPresets keeps only valid exact or wildcard domain patterns.
// Presets are editor suggestions, so malformed entries are ignored rather than
// preventing the service from starting.
func normalizeDomainPresets(raw string) string {
	if len(raw) > 4096 {
		raw = raw[:4096]
	}
	seen := make(map[string]bool)
	result := make([]string, 0, 8)
	for _, field := range strings.FieldsFunc(raw, func(char rune) bool {
		return char == ',' || char == '\n' || char == '\r'
	}) {
		pattern, err := validateDomainPattern(strings.TrimSpace(field))
		if err != nil || seen[pattern] {
			continue
		}
		seen[pattern] = true
		result = append(result, pattern)
		if len(result) == 64 {
			break
		}
	}
	return strings.Join(result, ",")
}

func domainPresets(options map[string]any) string {
	value, ok := options["domain_presets"].(string)
	if !ok {
		return defaultDomainPresets
	}
	return normalizeDomainPresets(value)
}

func parseConfig(options map[string]any) (config, error) {
	get := func(key string) string {
		value, _ := options[key].(string)
		return value
	}
	for _, key := range []string{"enabled", "capture_enabled"} {
		if get(key) != "0" && get(key) != "1" {
			return config{}, errors.New("invalid service flags")
		}
	}
	authValue := get("auth_enabled")
	if authValue == "" {
		authValue = "1"
	}
	if authValue != "0" && authValue != "1" {
		return config{}, errors.New("invalid service flags")
	}
	days, err := strconv.Atoi(get("retention_days"))
	if err != nil || days < 1 || days > 3650 || !validPort(get("port")) || !validPort(get("proxy_port")) || get("port") == get("proxy_port") {
		return config{}, errors.New("invalid retention or service ports")
	}
	if !validInterfaceName(get("lan_interface")) {
		return config{}, errors.New("invalid LAN interface")
	}
	cfg := config{
		Enabled: get("enabled") == "1", CaptureEnabled: get("capture_enabled") == "1",
		Days: days, Port: get("port"), ProxyPort: get("proxy_port"), LANInterface: get("lan_interface"),
		AuthEnabled: authValue == "1", SaveID: saveID(options), DomainPresets: domainPresets(options),
	}
	if get("db_type") == "postgres" {
		cfg.DB = databaseConfig{Kind: "postgres", Host: get("pg_host"), Port: get("pg_port"),
			Database: get("pg_dbname"), User: get("pg_user"), Password: get("pg_secret"), SSLMode: get("pg_sslmode")}
	} else {
		cfg.DB = databaseConfig{Kind: get("db_type"), Path: get("db_path")}
	}
	if err := cfg.DB.validate(); err != nil {
		return config{}, err
	}
	cfg.MCPToken = get("panel_key")
	if cfg.MCPToken == "" {
		cfg.MCPToken = get("mcp_token")
	}
	return cfg, nil
}

// Keep secrets out of RPC responses, including unknown future UCI options.
func publicSettings(options map[string]any) map[string]any {
	result := map[string]any{"save_id": saveID(options), "auth_enabled": "1"}
	for _, key := range strings.Fields("enabled capture_enabled port proxy_port lan_interface retention_days db_type db_path pg_host pg_port pg_dbname pg_user pg_sslmode") {
		if value, ok := options[key].(string); ok {
			result[key] = value
		}
	}
	result["domain_presets"] = domainPresets(options)
	if value, ok := options["auth_enabled"].(string); ok && (value == "0" || value == "1") {
		result["auth_enabled"] = value
	}
	for _, key := range []string{"pg_secret", "panel_key", "mcp_token"} {
		value, _ := options[key].(string)
		result["has_"+key] = value != ""
	}
	return result
}

func decode(reader io.Reader, target any) error {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		return invalid("invalid JSON request")
	}
	return nil
}

func publicCAFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return ""
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !certificate.IsCA {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}))
}

func publicCaptureCA() string { return publicCAFile(captureCert) }

func publicDatabaseCA() string { return publicCAFile(postgresCAPath) }

type app struct {
	state     *engine
	settings  atomic.Pointer[config]
	proxy     *proxyManager
	firewall  *nftablesManager
	authority *certificateAuthority
	instance  string

	runtimeMu sync.Mutex
	shutting  atomic.Bool
}

func (service *app) reload() error {
	next, err := readConfig()
	if err != nil {
		return err
	}
	service.applyConfig(next)
	return nil
}

func (service *app) applyConfig(next config) {
	service.runtimeMu.Lock()
	current := service.settings.Load()
	if current == nil {
		current = &config{}
	}
	restart := next.DB != current.DB || next.Port != current.Port || next.ProxyPort != current.ProxyPort ||
		next.LANInterface != current.LANInterface
	next.RestartRequired = restart
	if restart {
		next.DB, next.Port, next.ProxyPort, next.LANInterface = current.DB, current.Port, current.ProxyPort, current.LANInterface
	}
	service.settings.Store(&next)
	service.state.mu.Lock()
	if current.Enabled != next.Enabled {
		service.state.paused = !next.Enabled
	}
	if current.Enabled != next.Enabled || current.CaptureEnabled != next.CaptureEnabled {
		service.state.version++
	}
	service.state.mu.Unlock()
	service.runtimeMu.Unlock()
	if !service.shutting.Load() {
		service.syncRuntime()
	}
}

func policyAction(action string) bool {
	switch action {
	case "create_device", "update_device", "delete_device":
		return true
	default:
		return false
	}
}

// syncRuntime applies policy in fail-open order: bind proxy listeners first,
// then atomically change only the affected nft rules, and retire old listeners
// only after the kernel transaction committed.
func (service *app) syncRuntime() {
	if service.shutting.Load() || service.state == nil {
		return
	}
	service.runtimeMu.Lock()
	defer service.runtimeMu.Unlock()
	settings := service.settings.Load()
	if settings == nil {
		return
	}
	service.state.mu.RLock()
	devices := ordered(service.state.devices)
	service.state.mu.RUnlock()
	paused := !settings.Enabled || !settings.CaptureEnabled
	if paused {
		if service.firewall != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := service.firewall.Cleanup(ctx); err != nil {
				log.Printf("capture firewall cleanup failed: %v", err)
			}
			cancel()
		}
		if service.proxy != nil {
			service.proxy.apply(devices, true)
		}
		return
	}
	var ports map[int64]int
	if service.proxy != nil {
		ports = service.proxy.prepare(devices, false)
	}
	if service.firewall != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := service.firewall.ApplyDevices(ctx, devices, ports, false)
		if err != nil {
			log.Printf("capture firewall apply failed; removing rules to fail open: %v", err)
			_ = service.firewall.Cleanup(ctx)
		}
		cancel()
	}
	if service.proxy != nil {
		service.proxy.prune(devices, false)
	}
}

func (service *app) call(ctx context.Context, args request) (any, error) {
	if args.Action == "get_status" {
		service.state.mu.RLock()
		paused := service.state.paused
		version := service.state.version
		deviceCount := len(service.state.devices)
		service.state.mu.RUnlock()
		settings := service.settings.Load()
		if settings == nil {
			settings = &config{}
		}
		result := map[string]any{
			"mode": "capture", "running": true, "paused": paused, "capture_enabled": settings.CaptureEnabled,
			"version": version, "instance_id": service.instance, "config_revision": settings.Revision,
			"save_id": settings.SaveID, "restart_required": settings.RestartRequired,
			"port": settings.Port, "proxy_port": settings.ProxyPort, "lan_interface": settings.LANInterface,
			"db_type": settings.DB.Kind, "retention_days": settings.Days, "auth_enabled": settings.AuthEnabled,
			"devices": deviceCount, "ca_ready": publicCaptureCA() != "",
			"domain_presets": settings.DomainPresets,
		}
		if service.firewall != nil {
			status := service.firewall.Status()
			result["active_rules"] = status.Rules
			result["active_devices"] = status.Devices
			result["firewall_active"] = status.Active
			result["firewall_last_apply_ms"] = status.LastApplyMS
			result["firewall_error"] = status.LastError
		}
		if service.proxy != nil {
			result["proxy_inserts"] = service.proxy.inserts.Load()
			result["proxy_requests"] = service.proxy.requests.Load()
			result["proxy_errors"] = service.proxy.errors.Load()
		}
		return result, nil
	}
	if args.Action == "lan_devices" {
		return collectLanDevices(ctx), nil
	}
	result, err := service.state.call(ctx, args)
	if err == nil && policyAction(args.Action) && !service.shutting.Load() {
		service.syncRuntime()
	}
	return result, err
}

func (service *app) api(writer http.ResponseWriter, incoming *http.Request) {
	writer.Header().Set("Content-Type", "application/json")
	var args request
	if err := decode(http.MaxBytesReader(writer, incoming.Body, maxPayload), &args); err != nil {
		writer.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(writer).Encode(map[string]string{"error": publicError(err)})
		return
	}
	result, err := service.call(incoming.Context(), args)
	if err != nil {
		writer.WriteHeader(http.StatusBadRequest)
		result = map[string]string{"error": publicError(err)}
	}
	json.NewEncoder(writer).Encode(result)
}

// certHandler serves only the public capture CA certificate so LAN devices
// can install it by scanning a QR code, like mitmproxy's mitm.it page.
// The CA public certificate is not a secret; the private key never leaves
// the router. Everything else is 404.
func (service *app) certHandler() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, incoming *http.Request) {
		if incoming.Method != http.MethodGet ||
			(incoming.URL.Path != "/capture-manager-ca.pem" && incoming.URL.Path != "/capture-manager-ca.crt") {
			http.NotFound(writer, incoming)
			return
		}
		if service.authority == nil || service.authority.certificate == nil {
			http.Error(writer, "certificate unavailable", http.StatusServiceUnavailable)
			return
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: service.authority.certificate.Raw})
		writer.Header().Set("Content-Type", "application/x-x509-ca-cert")
		writer.Header().Set("Content-Disposition", "attachment; filename=capture-manager-ca.pem")
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = writer.Write(pemBytes)
	})
}

func (service *app) handler() http.Handler {
	mcp := service.mcpHandler()
	return http.HandlerFunc(func(writer http.ResponseWriter, incoming *http.Request) {
		cfg := service.settings.Load()
		if cfg == nil {
			http.Error(writer, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		writer.Header().Set("X-Frame-Options", "DENY")
		if !isAllowedManagementRequest(incoming) {
			http.Error(writer, "local requests only", http.StatusForbidden)
			return
		}
		if incoming.URL.Path != "/mcp" {
			http.NotFound(writer, incoming)
			return
		}
		if !service.authorizeMCP(writer, incoming, cfg) {
			return
		}
		if incoming.Method != http.MethodPost || strings.TrimSpace(strings.Split(incoming.Header.Get("Content-Type"), ";")[0]) != "application/json" {
			writer.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		incoming.Body = http.MaxBytesReader(writer, incoming.Body, maxPayload)
		mcp.ServeHTTP(writer, incoming)
	})
}

func waitGuardReady(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(guardReadyPath)
		if err == nil {
			fields := strings.Fields(string(data))
			if len(fields) == 3 && fields[1] == "1" {
				pid, pidErr := strconv.Atoi(fields[0])
				stamp, timeErr := strconv.ParseInt(fields[2], 10, 64)
				if pidErr == nil && timeErr == nil && syscall.Kill(pid, 0) == nil &&
					time.Since(time.Unix(0, stamp)) < 2*time.Second {
					return nil
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("firewall watchdog did not become ready")
}

func writeAtomicFile(path, value string, mode os.FileMode) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".capture-manager-*")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	_ = file.Chmod(mode)
	if _, err = file.WriteString(value); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	return err
}

func heartbeatText(phase string) string {
	return fmt.Sprintf("%d %d %s\n", os.Getpid(), time.Now().UnixNano(), phase)
}

func writeHeartbeat(phase string) {
	_ = writeAtomicFile(heartbeatPath, heartbeatText(phase), 0600)
}

func maintainHeartbeat(ctx context.Context, phase *atomic.Value) {
	writeHeartbeat(phase.Load().(string))
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			writeHeartbeat(phase.Load().(string))
		}
	}
}

func serve() error {
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)
	cfg, err := readConfig()
	if err != nil {
		return err
	}
	if !cfg.Enabled {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	state, err := newEngine(ctx, cfg.DB)
	if err != nil {
		return err
	}
	defer state.db.Close()
	authority, err := loadOrGenerateCaptureAuthority(captureDir)
	if err != nil {
		return err
	}
	state.runtime.httpClient = newScriptHTTPClient(nil)
	service := &app{state: state, authority: authority, instance: cfg.Revision}
	service.settings.Store(&cfg)
	if err := os.MkdirAll(filepath.Dir(captureLog), 0700); err != nil {
		return err
	}
	proxy, err := newProxyManager(state, authority, cfg.ProxyPort, captureLog)
	if err != nil {
		return err
	}
	defer proxy.closeLog()
	service.proxy = proxy
	service.firewall = newNftablesManager(cfg.ProxyPort, cfg.LANInterface, proxy.logger)
	public, err := net.Listen("tcp4", "127.0.0.1:"+cfg.Port)
	if err != nil {
		return err
	}
	defer public.Close()
	if err := os.MkdirAll(adminDir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(adminDir, 0700); err != nil {
		return err
	}
	_ = os.Remove(adminSocket)
	control, err := net.Listen("unix", adminSocket)
	if err != nil {
		return err
	}
	defer os.Remove(adminSocket)
	defer control.Close()
	admin := &http.Server{Handler: http.HandlerFunc(service.api), ReadTimeout: 5 * time.Second, WriteTimeout: 45 * time.Second}
	web := &http.Server{Handler: service.handler(), ReadTimeout: 5 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	exited := make(chan error, 2)
	go func() { exited <- admin.Serve(control) }()
	go func() { exited <- web.Serve(public) }()
	if portNumber, err := strconv.Atoi(cfg.Port); err == nil && portNumber > 0 && portNumber < 65535 {
		certListener, err := net.Listen("tcp4", "0.0.0.0:"+strconv.Itoa(portNumber+1))
		if err != nil {
			log.Printf("capture CA download listener unavailable: %v", err)
		} else {
			defer certListener.Close()
			certServer := &http.Server{Handler: service.certHandler(), ReadTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
			go func() { _ = certServer.Serve(certListener) }()
		}
	}

	if os.Getenv("CM_GUARD") == "1" {
		_ = os.Remove(heartbeatPath)
		_ = os.Remove(guardReadyPath)
		if err := waitGuardReady(5 * time.Second); err != nil {
			return err
		}
	}
	var phase atomic.Value
	phase.Store("initializing")
	heartbeatContext, stopHeartbeat := context.WithCancel(context.Background())
	if os.Getenv("CM_GUARD") == "1" {
		go maintainHeartbeat(heartbeatContext, &phase)
	} else {
		writeHeartbeat("initializing")
		go maintainHeartbeat(heartbeatContext, &phase)
	}
	service.syncRuntime()
	phase.Store("ready")
	writeHeartbeat("ready")

	var shutdownOnce sync.Once
	shutdown := func() error {
		var shutdownErr error
		shutdownOnce.Do(func() {
			service.runtimeMu.Lock()
			service.shutting.Store(true)
			stopHeartbeat()
			firewallContext, firewallCancel := context.WithTimeout(context.Background(), 5*time.Second)
			if service.firewall != nil {
				if err := service.firewall.Cleanup(firewallContext); err != nil {
					log.Printf("capture firewall shutdown cleanup failed: %v", err)
				}
			}
			firewallCancel()
			service.runtimeMu.Unlock()
			_ = os.Remove(heartbeatPath)
			drainContext, drainCancel := context.WithTimeout(context.Background(), 40*time.Second)
			if service.proxy != nil {
				_ = service.proxy.drain(drainContext)
			}
			drainCancel()
			httpContext, httpCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer httpCancel()
			adminDone := make(chan error, 1)
			go func() { adminDone <- admin.Shutdown(httpContext) }()
			shutdownErr = errors.Join(web.Shutdown(httpContext), <-adminDone)
		})
		return shutdownErr
	}
	cleanup := time.NewTimer(0)
	defer cleanup.Stop()
	for {
		select {
		case received := <-signals:
			if received == syscall.SIGHUP {
				if err := service.reload(); err != nil {
					log.Printf("configuration reload failed: %v", err)
				}
				continue
			}
			return shutdown()
		case <-cleanup.C:
			prune, done := context.WithTimeout(context.Background(), 5*time.Second)
			if err := state.db.prune(prune, service.settings.Load().Days); err != nil {
				log.Print("retention cleanup failed")
			}
			done()
			cleanup.Reset(time.Hour)
		case err := <-exited:
			if shutdownErr := shutdown(); err != nil {
				return err
			} else if shutdownErr != nil {
				return shutdownErr
			}
			return err
		}
	}
}

// rpcReadSchema and rpcWriteSchema are the single source of truth for the
// rpcd shell bridge. The ACL file under luci-app-capture-manager mirrors these
// lists so read-only LuCI users can inspect summaries while sensitive flow
// details (cookies, headers and bodies), script sources and run results stay
// behind write permission.
var rpcReadSchema = map[string]map[string]string{
	"status":               {},
	"settings":             {},
	"certificate":          {},
	"database_certificate": {},
	"list_devices":         {},
	"list_scripts":         {},
	"search_flows": {
		"device_id": "Integer", "host": "String", "from": "String", "to": "String", "limit": "Integer",
	},
	"list_script_runs": {"script_id": "Integer", "limit": "Integer"},
}

var rpcWriteSchema = map[string]map[string]string{
	"lan_devices":           {},
	"get_flow":              {"flow_id": "Integer"},
	"get_script":            {"script_id": "Integer"},
	"list_script_runs_full": {"script_id": "Integer", "limit": "Integer"},
	"create_device": {
		"name": "String", "note": "String", "macs": "String", "domains": "String",
		"cidrs": "String", "enabled": "Boolean",
	},
	"update_device": {
		"device_id": "Integer", "name": "String", "note": "String", "macs": "String",
		"domains": "String", "cidrs": "String", "enabled": "Boolean",
	},
	"delete_device": {"device_id": "Integer"},
	"create_script": {
		"name": "String", "code": "String", "device_ids": "String", "domains": "String", "enabled": "Boolean", "type": "String",
	},
	"update_script": {
		"script_id": "Integer", "name": "String", "code": "String", "device_ids": "String",
		"domains": "String", "enabled": "Boolean", "type": "String"},
	"delete_script": {"script_id": "Integer"},
	"apply":         {},
	"restart":       {},
}

// rpcListSchema converts the readable schema into the JSON shape consumed by
// rpcd's exec plugin loader. rpcd turns numeric signature values into ubus
// blob policies (8 = int8/boolean, 16 = int16, 32 = int32, 64 = int64);
// literal strings such as "Integer" would be treated as BLOBMSG_TYPE_STRING
// and reject real numeric or boolean arguments with Invalid argument.
func rpcListSchema() map[string]map[string]any {
	result := make(map[string]map[string]any, len(rpcReadSchema)+len(rpcWriteSchema))
	add := func(method string, params map[string]string) {
		policy := make(map[string]any, len(params))
		for name, kind := range params {
			switch kind {
			case "Boolean":
				policy[name] = 8
			case "Integer":
				policy[name] = 32
			default:
				policy[name] = "String"
			}
		}
		result[method] = policy
	}
	for method, params := range rpcReadSchema {
		add(method, params)
	}
	for method, params := range rpcWriteSchema {
		add(method, params)
	}
	return result
}

func rpcMethodAllowed(method string) bool {
	_, read := rpcReadSchema[method]
	_, write := rpcWriteSchema[method]
	return read || write
}

func decodeRPCParams(reader io.Reader, target *request) error {
	data, err := io.ReadAll(io.LimitReader(reader, maxPayload*2))
	if err != nil {
		return invalid("invalid request")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if json.Unmarshal(data, target) != nil {
		return invalid("invalid request")
	}
	return nil
}

func callAdmin(args request) (json.RawMessage, error) {
	client := &http.Client{Timeout: 40 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", adminSocket)
		},
	}}
	response, err := client.Post("http://localhost/api", "application/json", bytes.NewBufferString(asJSON(args)))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	var result json.RawMessage
	if json.NewDecoder(response.Body).Decode(&result) != nil {
		return nil, errors.New("invalid service reply")
	}
	return result, nil
}

func summarizeFlows(raw json.RawMessage) any {
	var payload struct {
		Flows *[]map[string]json.RawMessage `json:"flows"`
	}
	if json.Unmarshal(raw, &payload) != nil || payload.Flows == nil {
		return map[string]string{"error": "invalid service reply"}
	}
	flows := make([]map[string]json.RawMessage, 0, len(*payload.Flows))
	for _, item := range *payload.Flows {
		summary := map[string]json.RawMessage{}
		for _, key := range []string{"id", "device_id", "host", "created_at", "method", "path", "status", "fixture", "decrypted"} {
			if value, ok := item[key]; ok {
				summary[key] = value
			}
		}
		flows = append(flows, summary)
	}
	return map[string]any{"flows": flows}
}

func summarizeScripts(raw json.RawMessage) any {
	var payload struct {
		Scripts *[]map[string]json.RawMessage `json:"scripts"`
	}
	if json.Unmarshal(raw, &payload) != nil || payload.Scripts == nil {
		return map[string]string{"error": "invalid service reply"}
	}
	scripts := make([]map[string]json.RawMessage, 0, len(*payload.Scripts))
	for _, item := range *payload.Scripts {
		summary := map[string]json.RawMessage{}
		for _, key := range []string{"id", "name", "device_ids", "domains", "enabled", "type"} {
			if value, ok := item[key]; ok {
				summary[key] = value
			}
		}
		scripts = append(scripts, summary)
	}
	return map[string]any{"scripts": scripts}
}

func summarizeRuns(raw json.RawMessage) any {
	var payload struct {
		Runs *[]map[string]json.RawMessage `json:"runs"`
	}
	if json.Unmarshal(raw, &payload) != nil || payload.Runs == nil {
		return map[string]string{"error": "invalid service reply"}
	}
	runs := make([]map[string]json.RawMessage, 0, len(*payload.Runs))
	for _, item := range *payload.Runs {
		summary := map[string]json.RawMessage{}
		for _, key := range []string{"id", "script_id", "flow_id", "ok", "created_at"} {
			if value, ok := item[key]; ok {
				summary[key] = value
			}
		}
		runs = append(runs, summary)
	}
	return map[string]any{"runs": runs}
}

func rpc(method string) any {
	if !rpcMethodAllowed(method) {
		return map[string]string{"error": "unsupported operation"}
	}
	if method == "settings" {
		options, err := readOptions()
		if err != nil {
			return map[string]string{"error": "UCI unavailable"}
		}
		return publicSettings(options)
	}
	if method == "lan_devices" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return collectLanDevices(ctx)
	}
	if method == "certificate" {
		return map[string]string{"pem": publicCaptureCA(), "filename": "capture-manager-ca.pem"}
	}
	if method == "database_certificate" {
		return map[string]string{"pem": publicDatabaseCA(), "filename": "postgres-ca.pem"}
	}
	if method == "apply" || method == "restart" {
		action := "reload"
		if method == "restart" {
			action = "restart"
		}
		options, err := readOptions()
		if err != nil {
			return map[string]string{"error": "UCI unavailable"}
		}
		// Stopping must still work when the saved database settings are broken.
		if _, err := parseConfig(options); err != nil && options["enabled"] != "0" {
			return map[string]string{"error": "invalid UCI settings"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		err = exec.CommandContext(ctx, "/etc/init.d/capture-manager", action).Run()
		return map[string]bool{"ok": err == nil}
	}
	var args request
	if err := decodeRPCParams(os.Stdin, &args); err != nil {
		return map[string]string{"error": publicError(err)}
	}
	switch method {
	case "status":
		args.Action = "get_status"
	case "list_script_runs", "list_script_runs_full":
		args.Action = "list_script_runs"
	default:
		args.Action = method
	}
	raw, err := callAdmin(args)
	if err != nil {
		if method == "status" {
			return map[string]bool{"running": false}
		}
		return map[string]string{"error": "capture service unavailable"}
	}
	var errorCheck map[string]json.RawMessage
	if json.Unmarshal(raw, &errorCheck) == nil {
		if _, failed := errorCheck["error"]; failed {
			return raw
		}
	}
	switch method {
	case "list_scripts":
		return summarizeScripts(raw)
	case "search_flows":
		return summarizeFlows(raw)
	case "list_script_runs":
		return summarizeRuns(raw)
	}
	return raw
}

func cleanupFirewallCommand() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	firewall := newNftablesManager("", "", log.New(io.Discard, "", 0))
	return firewall.Cleanup(ctx)
}

func main() {
	syscall.Umask(0077)
	if len(os.Args) == 2 && os.Args[1] == "list" {
		json.NewEncoder(os.Stdout).Encode(rpcListSchema())
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "call" {
		json.NewEncoder(os.Stdout).Encode(rpc(os.Args[2]))
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "cleanup" {
		if err := cleanupFirewallCommand(); err != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "guard" {
		if err := runGuard(); err != nil {
			log.Printf("firewall watchdog stopped: %v", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 2 || os.Args[1] != "serve" {
		log.Fatal("expected serve, guard, cleanup, list or call")
	}
	if err := serve(); err != nil {
		log.Printf("capture-manager stopped: %v", err)
		os.Exit(1)
	}
}
