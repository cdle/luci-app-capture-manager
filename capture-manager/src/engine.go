package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/dop251/goja"
	"github.com/dop251/goja/parser"
)

type invalid string

func (message invalid) Error() string { return string(message) }

type device struct {
	ID      int64    `json:"id"`
	Name    string   `json:"name"`
	Note    string   `json:"note,omitempty"`
	MACs    []string `json:"macs"`
	Domains []string `json:"domains"`
	Enabled bool     `json:"enabled"`
}

type script struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	Code      string   `json:"code"`
	DeviceIDs []int64  `json:"device_ids"`
	Domains   []string `json:"domains"`
	Enabled   bool     `json:"enabled"`
	// Type is "" (observe, run after capture), "http-request" or
	// "http-response" (Shadowrocket-style rewrite in the forwarding path).
	Type    string `json:"type,omitempty"`
	program *goja.Program
}

type request struct {
	Action    string  `json:"action"`
	DeviceID  int64   `json:"device_id"`
	ScriptID  int64   `json:"script_id"`
	FlowID    int64   `json:"flow_id"`
	Name      *string `json:"name"`
	MACs      *string `json:"macs"`
	Domains   *string `json:"domains"`
	DeviceIDs *string `json:"device_ids"`
	Code      *string `json:"code"`
	Type      *string `json:"type"`
	Enabled   *bool   `json:"enabled"`
	Note      *string `json:"note"`
	CIDRs     *string `json:"cidrs"`
	Host      string  `json:"host"`
	From      string  `json:"from"`
	To        string  `json:"to"`
	Limit     int     `json:"limit"`
}

type engine struct {
	db      *store
	runtime *scriptRuntime
	mu      sync.RWMutex
	version uint64
	paused  bool
	devices map[int64]device
	scripts map[int64]script
}

type scriptRuntime struct {
	httpClient *scriptHTTPClient
}

func newEngine(ctx context.Context, cfg databaseConfig) (*engine, error) {
	db, err := openStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	state := &engine{db: db, version: 1, runtime: &scriptRuntime{}}
	state.runtime.httpClient = newScriptHTTPClient(nil)
	state.devices, err = loadRecords[device](ctx, db, "devices")
	if err == nil {
		state.scripts, err = loadRecords[script](ctx, db, "scripts")
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	for id, item := range state.devices {
		item.ID = id
		state.devices[id] = item
	}
	for id, item := range state.scripts {
		item.ID = id
		item.program, err = compile(item.Code)
		if err != nil {
			db.Close()
			return nil, err
		}
		state.scripts[id] = item
	}
	return state, nil
}

func ordered[record any](items map[int64]record) []record {
	ids := make([]int64, 0, len(items))
	for id := range items {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	result := make([]record, 0, len(ids))
	for _, id := range ids {
		result = append(result, items[id])
	}
	return result
}

func canonical(text string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(text), "."))
}

func csv(text string) []string {
	return strings.FieldsFunc(text, func(char rune) bool { return char == ',' || char == '\n' })
}

func updateFields(args request, name *string, enabled *bool, domains *[]string) error {
	if args.Name != nil {
		*name = strings.TrimSpace(*args.Name)
	}
	if *name == "" || len(*name) > 96 {
		return invalid("name must be 1–96 bytes")
	}
	if args.Enabled != nil {
		*enabled = *args.Enabled
	}
	if args.Domains != nil {
		list := []string{}
		for _, raw := range csv(*args.Domains) {
			host, err := validateDomainPattern(raw)
			if err != nil || len(list) >= 64 {
				return invalid("use up to 64 exact or *.example.com domain patterns")
			}
			list = append(list, host)
		}
		sort.Strings(list)
		*domains = slices.Compact(list)
	}
	return nil
}

func (state *engine) changeDevice(ctx context.Context, args request) (any, error) {
	item, found := state.devices[args.DeviceID]
	switch args.Action {
	case "create_device":
		if args.DeviceID != 0 || len(state.devices) >= 256 {
			return nil, invalid("invalid device creation or limit reached")
		}
		item = device{Enabled: true, Domains: []string{}}
	case "update_device", "delete_device":
		if !found {
			return nil, invalid("device not found")
		}
		if args.Action == "delete_device" {
			for _, job := range state.scripts {
				if slices.Contains(job.DeviceIDs, item.ID) {
					return nil, invalid("remove the device from saved scripts first")
				}
			}
			if err := state.db.remove(ctx, "devices", item.ID); err != nil {
				return nil, err
			}
			delete(state.devices, item.ID)
			return map[string]int64{"deleted": item.ID}, nil
		}
	}
	if err := updateFields(args, &item.Name, &item.Enabled, &item.Domains); err != nil {
		return nil, err
	}
	if args.CIDRs != nil && strings.TrimSpace(*args.CIDRs) != "" {
		return nil, invalid("CIDR capture is not supported; configure explicit domains")
	}
	if args.Note != nil {
		note := strings.TrimSpace(*args.Note)
		if len(note) > 256 {
			return nil, invalid("note must be at most 256 bytes")
		}
		item.Note = note
	}
	if args.MACs != nil {
		item.MACs = []string{}
		for _, raw := range csv(*args.MACs) {
			mac, err := validMAC(strings.TrimSpace(raw))
			if err != nil || slices.Contains(item.MACs, mac) || len(item.MACs) >= 8 {
				return nil, invalid("expected unique unicast MAC addresses")
			}
			for id, other := range state.devices {
				if id != item.ID && slices.Contains(other.MACs, mac) {
					return nil, invalid("MAC address already in use")
				}
			}
			item.MACs = append(item.MACs, mac)
		}
	}
	if len(item.MACs) == 0 || len(item.MACs) > 8 {
		return nil, invalid("expected 1–8 MAC addresses")
	}
	id, err := state.db.save(ctx, "devices", item.ID, item)
	if err == nil {
		item.ID = id
		state.devices[id] = item
	}
	return item, err
}

func compile(code string) (*goja.Program, error) {
	if len(code) == 0 || len(code) > 32768 {
		return nil, invalid("script must be 1–32768 bytes")
	}
	source, err := goja.Parse("script.js", code, parser.WithDisableSourceMaps)
	if err != nil {
		return nil, invalid("script syntax error")
	}
	program, err := goja.CompileAST(source, true)
	if err != nil {
		return nil, invalid("script syntax error")
	}
	return program, nil
}

func (state *engine) changeScript(ctx context.Context, args request) (any, error) {
	item, found := state.scripts[args.ScriptID]
	if args.Action == "create_script" {
		if args.ScriptID != 0 || len(state.scripts) >= 32 {
			return nil, invalid("invalid script creation or limit reached")
		}
		item = script{Enabled: true, DeviceIDs: []int64{}, Domains: []string{}}
	} else if !found {
		return nil, invalid("script not found")
	} else if args.Action == "delete_script" {
		if err := state.db.remove(ctx, "scripts", item.ID); err != nil {
			return nil, err
		}
		delete(state.scripts, item.ID)
		return map[string]int64{"deleted": item.ID}, nil
	}
	if err := updateFields(args, &item.Name, &item.Enabled, &item.Domains); err != nil {
		return nil, err
	}
	if args.Type != nil {
		switch *args.Type {
		case "", "observe":
			item.Type = ""
		case "http-request", "http-response":
			item.Type = *args.Type
		default:
			return nil, invalid("invalid script type")
		}
	}
	if args.Code != nil || item.program == nil {
		if args.Code == nil {
			return nil, invalid("missing code")
		}
		program, err := compile(*args.Code)
		if err != nil {
			return nil, err
		}
		item.Code, item.program = *args.Code, program
	}
	if args.DeviceIDs != nil {
		item.DeviceIDs = []int64{}
		for _, raw := range csv(*args.DeviceIDs) {
			id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
			if _, found := state.devices[id]; err != nil || !found || len(item.DeviceIDs) >= 256 {
				return nil, invalid("invalid device list")
			}
			item.DeviceIDs = append(item.DeviceIDs, id)
		}
		slices.Sort(item.DeviceIDs)
		item.DeviceIDs = slices.Compact(item.DeviceIDs)
	}
	id, err := state.db.save(ctx, "scripts", item.ID, item)
	if err == nil {
		item.ID = id
		state.scripts[id] = item
	}
	return item, err
}

func (state *engine) call(ctx context.Context, args request) (any, error) {
	switch args.Action {
	case "search_flows", "get_flow":
		items, err := state.db.flows(ctx, args)
		if err != nil {
			return nil, err
		}
		if args.Action == "get_flow" {
			if args.FlowID <= 0 || len(items) == 0 {
				return nil, invalid("event not found")
			}
			return items[0], nil
		}
		return map[string]any{"flows": items}, nil
	case "list_script_runs":
		items, err := state.db.runs(ctx, args.ScriptID, args.Limit)
		return map[string]any{"runs": items}, err
	case "get_policy", "list_devices", "list_scripts", "get_device", "get_script":
		state.mu.RLock()
		defer state.mu.RUnlock()
		switch args.Action {
		case "get_device":
			item, found := state.devices[args.DeviceID]
			if !found {
				return nil, invalid("device not found")
			}
			return item, nil
		case "get_script":
			item, found := state.scripts[args.ScriptID]
			if !found {
				return nil, invalid("script not found")
			}
			return item, nil
		case "list_scripts":
			return map[string]any{"scripts": ordered(state.scripts)}, nil
		default:
			return map[string]any{"devices": ordered(state.devices), "version": state.version, "paused": state.paused}, nil
		}
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	// Publish a new revision only after the database accepted the change.
	if state.paused {
		return nil, invalid("capture management paused")
	}
	var output any
	var err error
	switch args.Action {
	case "create_device", "update_device", "delete_device":
		output, err = state.changeDevice(ctx, args)
	case "create_script", "update_script", "delete_script":
		output, err = state.changeScript(ctx, args)
	default:
		return nil, invalid("unknown operation")
	}
	if err == nil {
		state.version++
	}
	return output, err
}

func (state *engine) applyScripts(ctx context.Context, event flow) {
	state.mu.RLock()
	scripts := ordered(state.scripts)
	state.mu.RUnlock()
	for _, job := range scripts {
		if job.Type != "" || !job.Enabled || (len(job.DeviceIDs) > 0 && !slices.Contains(job.DeviceIDs, event.DeviceID)) ||
			(len(job.Domains) > 0 && !scriptDomainMatches(job.Domains, event.Host)) {
			continue
		}
		_ = state.run(ctx, job, event)
	}
}

// Script domain filters historically used suffix matching. Keep that contract
// for migrated scripts while device capture policy remains exact/wildcard.
func scriptDomainMatches(patterns []string, host string) bool {
	host = canonical(host)
	if host == "" {
		return false
	}
	for _, pattern := range patterns {
		pattern = canonical(pattern)
		if strings.HasPrefix(pattern, "*.") {
			if domainMatches([]string{pattern}, host) {
				return true
			}
			continue
		}
		if host == pattern || strings.HasSuffix(host, "."+pattern) {
			return true
		}
	}
	return false
}

func publicError(err error) string {
	var message invalid
	if errors.As(err, &message) {
		return string(message)
	}
	return "operation failed"
}

func asJSON(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		return "null"
	}
	return string(data)
}

// rewriteScripts runs matching http-request/http-response scripts in order,
// chaining each $done({...}) result into the next. Fail-open: a script that
// errors or times out leaves the data unchanged.
func (state *engine) rewriteScripts(ctx context.Context, kind string, event flow) map[string]any {
	state.mu.RLock()
	scripts := ordered(state.scripts)
	state.mu.RUnlock()
	var result map[string]any
	for _, job := range scripts {
		if job.Type != kind || !job.Enabled ||
			(len(job.DeviceIDs) > 0 && !slices.Contains(job.DeviceIDs, event.DeviceID)) ||
			(len(job.Domains) > 0 && !scriptDomainMatches(job.Domains, event.Host)) {
			continue
		}
		runCtx, cancel := context.WithTimeout(ctx, rewriteTimeout)
		done, err := state.runDone(runCtx, job, event)
		cancel()
		if err == nil && done != nil {
			applyRewrite(&event, kind, done)
			if result == nil {
				result = map[string]any{}
			}
			for key, value := range done {
				result[key] = value
			}
		}
	}
	return result
}

func (state *engine) hasRewrite(kind string, deviceID int64, host string) bool {
	state.mu.RLock()
	defer state.mu.RUnlock()
	for _, job := range state.scripts {
		if job.Type == kind && job.Enabled &&
			(len(job.DeviceIDs) == 0 || slices.Contains(job.DeviceIDs, deviceID)) &&
			(len(job.Domains) == 0 || scriptDomainMatches(job.Domains, host)) {
			return true
		}
	}
	return false
}

func applyRewrite(event *flow, kind string, done map[string]any) {
	if headers, ok := done["headers"].(map[string]any); ok {
		converted := make(map[string]string, len(headers))
		for name, value := range headers {
			converted[name] = fmt.Sprint(value)
		}
		if kind == "http-request" {
			event.RequestHeaders = converted
		} else {
			event.ResponseHeaders = converted
		}
	}
	if body, ok := done["body"].(string); ok {
		if kind == "http-request" {
			event.RequestBody = body
		} else {
			event.ResponseBody = body
		}
	}
	if url, ok := done["url"].(string); ok && kind == "http-request" {
		event.Path = url
	}
	if kind == "http-response" {
		switch status := done["status"].(type) {
		case int64:
			event.Status = int(status)
		case float64:
			event.Status = int(status)
		}
	}
}

func doneStatus(done map[string]any) (int, bool) {
	switch status := done["status"].(type) {
	case int64:
		return int(status), true
	case float64:
		return int(status), true
	}
	return 0, false
}
