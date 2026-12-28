package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeNFTExecutor struct {
	listJSON   string
	listErr    error
	scripts    []string
	listCalls  int
	scriptFail error
}

func (fake *fakeNFTExecutor) Run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	if len(args) > 0 && args[0] == "-j" {
		fake.listCalls++
		if fake.listErr != nil {
			return nil, fake.listErr
		}
		return []byte(fake.listJSON), nil
	}
	if len(args) >= 2 && args[0] == "-f" {
		fake.scripts = append(fake.scripts, stdin)
		if fake.scriptFail != nil {
			return nil, fake.scriptFail
		}
	}
	return nil, nil
}

func testNFTManager(executor nftExecutor) *nftablesManager {
	manager := newNftablesManager("28180", "br-lan", nil)
	manager.executor = executor
	manager.lockPath = ""
	return manager
}

func nftRulesForTest() []nftRule {
	return buildNFTRules([]device{
		{ID: 1, Enabled: true, MACs: []string{"aa:bb:cc:dd:ee:01"}, Domains: []string{"a.example.test"}},
	}, map[int64]int{1: 28180}, "br-lan", false)
}

func TestBuildNFTRules(t *testing.T) {
	devices := []device{
		{ID: 1, Enabled: true, MACs: []string{"aa:bb:cc:dd:ee:01", "02:00:00:00:00:02"}, Domains: []string{"a.example.test"}},
		{ID: 2, Enabled: false, MACs: []string{"02:00:00:00:00:03"}, Domains: []string{"b.example.test"}},
		{ID: 3, Enabled: false, MACs: []string{"02:00:00:00:00:04"}, Domains: []string{"c.example.test"}},
		{ID: 4, Enabled: true, MACs: []string{"02:00:00:00:00:05"}, Domains: nil},
	}
	rules := buildNFTRules(devices, map[int64]int{1: 28180, 2: 28181, 3: 28182, 4: 28183}, "br-lan", false)
	if len(rules) != 4 {
		t.Fatalf("expected v4+v6 per-MAC rules, got %#v", rules)
	}
	for _, rule := range rules {
		if rule.DeviceID != 1 || rule.Port != 28180 || !(strings.Contains(rule.Line, "dnat ip to 127.0.0.1:28180") || strings.Contains(rule.Line, "dnat ip6 to [::1]:28180")) ||
			!strings.Contains(rule.Line, `tcp dport { 80, 443 }`) || !strings.Contains(rule.Line, `iifname "br-lan"`) {
			t.Fatalf("unexpected rule: %#v", rule)
		}
	}
	if paused := buildNFTRules(devices, map[int64]int{1: 28180}, "br-lan", true); len(paused) != 0 {
		t.Fatal("paused policy generated firewall rules")
	}
	if invalid := buildNFTRules(devices, map[int64]int{1: 28180}, "bad iface", false); len(invalid) != 0 {
		t.Fatal("invalid interface generated firewall rules")
	}
}

func TestNFTInitialApplyIsOneAtomicBatch(t *testing.T) {
	executor := &fakeNFTExecutor{listErr: errNFTMissing}
	manager := testNFTManager(executor)
	rules := nftRulesForTest()
	if err := manager.Apply(context.Background(), rules); err != nil {
		t.Fatal(err)
	}
	if executor.listCalls != 1 || len(executor.scripts) != 1 {
		t.Fatalf("unexpected calls: list=%d scripts=%d", executor.listCalls, len(executor.scripts))
	}
	script := executor.scripts[0]
	for _, expected := range []string{"add table inet capture_manager", "add chain inet capture_manager prerouting",
		"add rule inet capture_manager prerouting", "tcp dport { 80, 443 }"} {
		if !strings.Contains(script, expected) {
			t.Fatalf("batch missing %q:\n%s", expected, script)
		}
	}
	for _, forbidden := range []string{"flush", "delete table"} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("initial batch unexpectedly contains %q:\n%s", forbidden, script)
		}
	}
	status := manager.Status()
	if !status.Active || status.Rules != 2 || status.Devices != 1 {
		t.Fatalf("unexpected status: %+v", status)
	}
}

func TestNFTIncrementalApplyTouchesOnlyChangedHandles(t *testing.T) {
	first := nftRulesForTest()[0]
	second := buildNFTRules([]device{
		{ID: 2, Enabled: true, MACs: []string{"02:00:00:00:00:02"}, Domains: []string{"old.example.test"}},
	}, map[int64]int{2: 28181}, "br-lan", false)[0]
	third := buildNFTRules([]device{
		{ID: 3, Enabled: true, MACs: []string{"02:00:00:00:00:03"}, Domains: []string{"new.example.test"}},
	}, map[int64]int{3: 28182}, "br-lan", false)[0]
	executor := &fakeNFTExecutor{listJSON: `{"nftables":[{"rule":{"family":"inet","table":"capture_manager","chain":"prerouting","handle":10,"comment":"` +
		first.Comment + `"}},{"rule":{"family":"inet","table":"capture_manager","chain":"prerouting","handle":11,"comment":"` +
		second.Comment + `"}}]}`}
	manager := testNFTManager(executor)
	if err := manager.Apply(context.Background(), []nftRule{first, third}); err != nil {
		t.Fatal(err)
	}
	if len(executor.scripts) != 1 {
		t.Fatalf("expected one transaction, got %d", len(executor.scripts))
	}
	script := executor.scripts[0]
	if !strings.Contains(script, "delete rule inet capture_manager prerouting handle 11") ||
		!strings.Contains(script, "add rule inet capture_manager prerouting "+third.Line) {
		t.Fatalf("unexpected incremental transaction:\n%s", script)
	}
	if strings.Contains(script, "handle 10") || strings.Contains(strings.ToLower(script), "flush") ||
		strings.Contains(script, "delete table") {
		t.Fatalf("unchanged or destructive operation in transaction:\n%s", script)
	}

	executor.listJSON = `{"nftables":[{"rule":{"family":"inet","table":"capture_manager","chain":"prerouting","handle":10,"comment":"` +
		first.Comment + `"}},{"rule":{"family":"inet","table":"capture_manager","chain":"prerouting","handle":12,"comment":"` +
		third.Comment + `"}}]}`
	executor.scripts = nil
	if err := manager.Apply(context.Background(), []nftRule{first, third}); err != nil {
		t.Fatal(err)
	}
	if len(executor.scripts) != 0 {
		t.Fatalf("unchanged policy submitted an nft transaction: %#v", executor.scripts)
	}
}

func TestNFTCleanupIsAtomicAndTransientErrorsStayFailOpen(t *testing.T) {
	executor := &fakeNFTExecutor{}
	manager := testNFTManager(executor)
	if err := manager.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(executor.scripts) != 1 || executor.scripts[0] != "delete table inet capture_manager\n" {
		t.Fatalf("unexpected cleanup script: %#v", executor.scripts)
	}

	executor = &fakeNFTExecutor{listJSON: "not-json"}
	manager = testNFTManager(executor)
	if err := manager.Apply(context.Background(), nftRulesForTest()); err == nil {
		t.Fatal("invalid nft JSON was accepted")
	}
	if manager.Status().LastError == "" {
		t.Fatal("firewall error status not recorded")
	}
	executor = &fakeNFTExecutor{listErr: errNFTMissing, scriptFail: errors.New("boom")}
	manager = testNFTManager(executor)
	if err := manager.Apply(context.Background(), nftRulesForTest()); err == nil {
		t.Fatal("failed firewall transaction was ignored")
	}
}
