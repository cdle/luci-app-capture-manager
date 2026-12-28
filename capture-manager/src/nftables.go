package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	nftFamily = "inet"
	nftTable  = "capture_manager"
	nftChain  = "prerouting"
	nftPrefix = "cm-"
)

var errNFTMissing = errors.New("nft table missing")

type nftExecutor interface {
	Run(ctx context.Context, stdin string, args ...string) ([]byte, error)
}

type execNFT struct{}

func (execNFT) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, "nft", args...)
	if stdin != "" {
		command.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		message := strings.TrimSpace(stderr.String())
		if len(message) > 240 {
			message = message[:240]
		}
		if strings.Contains(message, "No such file or directory") ||
			strings.Contains(message, "does not exist") ||
			strings.Contains(message, "No such file") {
			return []byte(stdout.String()), fmt.Errorf("%w: %s", errNFTMissing, message)
		}
		return []byte(stdout.String()), fmt.Errorf("nft failed: %.240s", message)
	}
	return []byte(stdout.String()), nil
}

type nftRule struct {
	Key      string
	Comment  string
	Line     string
	DeviceID int64
	MAC      string
	Port     int
}

type nftRuleState struct {
	handle int
	line   string
}

type firewallStatus struct {
	Table       string
	Chain       string
	Rules       int
	Devices     int
	LastApplyMS int64
	Active      bool
	LastError   string
}

type nftablesManager struct {
	basePort     string
	lanInterface string
	logger       *log.Logger
	executor     nftExecutor
	lockPath     string

	mu           sync.Mutex
	rules        map[string]nftRule
	handles      map[string]int
	lastApplyMS  int64
	lastError    string
	tablePresent bool
	lastApplied  time.Time
}

func newNftablesManager(basePort, lanInterface string, logger *log.Logger) *nftablesManager {
	return &nftablesManager{
		basePort: basePort, lanInterface: lanInterface, logger: logger, executor: execNFT{},
		lockPath: filepath.Join(adminDir, "nft.lock"), rules: map[string]nftRule{}, handles: map[string]int{},
	}
}

func validInterfaceName(value string) bool {
	if value == "" || len(value) > 15 || strings.ContainsAny(value, " \t\r\n\"'\\/$`;{}") {
		return false
	}
	return true
}

func buildNFTRules(devices []device, ports map[int64]int, lanInterface string, paused bool) []nftRule {
	if paused || !validInterfaceName(lanInterface) {
		return nil
	}
	var result []nftRule
	for _, item := range devices {
		if !item.Enabled || len(item.Domains) == 0 || len(item.MACs) == 0 {
			continue
		}
		port, found := ports[item.ID]
		if !found || port < 1 || port > 65535 {
			continue
		}
		for _, mac := range item.MACs {
			normalized, err := validMAC(mac)
			if err != nil {
				continue
			}
			compact := strings.ReplaceAll(normalized, ":", "")
			key := fmt.Sprintf("%sv4-%d-%s-%d", nftPrefix, item.ID, compact, port)
			line := fmt.Sprintf(`iifname "%s" ether saddr %s meta nfproto ipv4 meta l4proto tcp tcp dport { 80, 443 } dnat ip to 127.0.0.1:%d comment "%s"`,
				lanInterface, normalized, port, key)
			result = append(result, nftRule{
				Key: key, Comment: key, Line: line, DeviceID: item.ID, MAC: normalized, Port: port,
			})
			key6 := fmt.Sprintf("%sv6-%d-%s-%d", nftPrefix, item.ID, compact, port)
			line6 := fmt.Sprintf(`iifname "%s" ether saddr %s meta nfproto ipv6 meta l4proto tcp tcp dport { 80, 443 } dnat ip6 to [::1]:%d comment "%s"`,
				lanInterface, normalized, port, key6)
			result = append(result, nftRule{
				Key: key6, Comment: key6, Line: line6, DeviceID: item.ID, MAC: normalized, Port: port,
			})
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Key < result[j].Key })
	return result
}

func (manager *nftablesManager) withLock(ctx context.Context, perform func() error) error {
	if manager.lockPath == "" {
		return perform()
	}
	if err := os.MkdirAll(filepath.Dir(manager.lockPath), 0700); err != nil {
		return err
	}
	file, err := os.OpenFile(manager.lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
	if err := ctx.Err(); err != nil {
		return err
	}
	return perform()
}

func (manager *nftablesManager) list(ctx context.Context) (map[string]nftRuleState, bool, error) {
	data, err := manager.executor.Run(ctx, "", "-j", "list", "table", nftFamily, nftTable)
	if err != nil {
		if errors.Is(err, errNFTMissing) || strings.Contains(err.Error(), errNFTMissing.Error()) {
			return map[string]nftRuleState{}, false, nil
		}
		return nil, false, err
	}
	var payload struct {
		Nftables []struct {
			Rule *struct {
				Family  string `json:"family"`
				Table   string `json:"table"`
				Chain   string `json:"chain"`
				Handle  int    `json:"handle"`
				Comment string `json:"comment"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, false, errors.New("invalid nft JSON")
	}
	rules := map[string]nftRuleState{}
	for _, entry := range payload.Nftables {
		if entry.Rule == nil || entry.Rule.Table != nftTable || entry.Rule.Chain != nftChain {
			continue
		}
		comment := entry.Rule.Comment
		if !strings.HasPrefix(comment, nftPrefix) {
			continue
		}
		rules[comment] = nftRuleState{handle: entry.Rule.Handle}
	}
	return rules, true, nil
}

// Apply compares the desired per-MAC DNAT rules with the live table and submits
// only changed rule handles in one nft transaction. It never flushes a chain or
// touches conntrack.
func (manager *nftablesManager) Apply(ctx context.Context, rules []nftRule) error {
	return manager.withLock(ctx, func() error {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		start := time.Now()
		existing, tableExists, err := manager.list(ctx)
		if err != nil {
			manager.lastError = "nft list failed"
			return err
		}
		desired := make(map[string]nftRule, len(rules))
		for _, rule := range rules {
			desired[rule.Key] = rule
		}
		var batch strings.Builder
		if len(desired) == 0 {
			if tableExists {
				batch.WriteString("delete table " + nftFamily + " " + nftTable + "\n")
			}
		} else {
			if !tableExists {
				batch.WriteString("add table " + nftFamily + " " + nftTable + "\n")
				batch.WriteString("add chain " + nftFamily + " " + nftTable + " " + nftChain +
					" { type nat hook prerouting priority dstnat; policy accept; }\n")
			}
			for key, state := range existing {
				if _, keep := desired[key]; !keep {
					fmt.Fprintf(&batch, "delete rule %s %s %s handle %d\n", nftFamily, nftTable, nftChain, state.handle)
				}
			}
			for key, rule := range desired {
				if _, found := existing[key]; found {
					continue
				}
				fmt.Fprintf(&batch, "add rule %s %s %s %s\n", nftFamily, nftTable, nftChain, rule.Line)
			}
		}
		if batch.Len() != 0 {
			if _, err := manager.executor.Run(ctx, batch.String(), "-f", "-"); err != nil {
				manager.lastError = "nft apply failed"
				return err
			}
		}
		manager.rules = desired
		manager.handles = map[string]int{}
		for key, state := range existing {
			if _, keep := desired[key]; keep {
				manager.handles[key] = state.handle
			}
		}
		manager.lastApplyMS = time.Since(start).Milliseconds()
		manager.lastError = ""
		manager.tablePresent = len(desired) != 0
		manager.lastApplied = time.Now()
		return nil
	})
}

func (manager *nftablesManager) ApplyDevices(ctx context.Context, devices []device, ports map[int64]int, paused bool) error {
	rules := buildNFTRules(devices, ports, manager.lanInterface, paused)
	if len(rules) == 0 {
		return manager.Cleanup(ctx)
	}
	if err := ensureRouteLocalnet(manager.lanInterface); err != nil {
		manager.mu.Lock()
		manager.lastError = "loopback routing unavailable"
		manager.mu.Unlock()
		return err
	}
	return manager.Apply(ctx, rules)
}

// Cleanup removes the dedicated table atomically. It is used on stop, disable
// and uninstall; it never flushes any pre-existing firewall table.
func (manager *nftablesManager) Cleanup(ctx context.Context) error {
	return manager.withLock(ctx, func() error {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		start := time.Now()
		_, err := manager.executor.Run(ctx, "delete table "+nftFamily+" "+nftTable+"\n", "-f", "-")
		if err != nil && !errors.Is(err, errNFTMissing) && !strings.Contains(err.Error(), errNFTMissing.Error()) {
			manager.lastError = "nft cleanup failed"
			return err
		}
		if err := restoreRouteLocalnet(); err != nil {
			manager.lastError = "loopback routing restore failed"
			return err
		}
		manager.rules = map[string]nftRule{}
		manager.handles = map[string]int{}
		manager.tablePresent = false
		manager.lastApplyMS = time.Since(start).Milliseconds()
		manager.lastError = ""
		manager.lastApplied = time.Now()
		return nil
	})
}

func (manager *nftablesManager) Status() firewallStatus {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	devices := map[int64]bool{}
	for _, rule := range manager.rules {
		devices[rule.DeviceID] = true
	}
	return firewallStatus{
		Table: nftFamily + " " + nftTable, Chain: nftChain, Rules: len(manager.rules),
		Devices: len(devices), LastApplyMS: manager.lastApplyMS, Active: manager.tablePresent,
		LastError: manager.lastError,
	}
}
