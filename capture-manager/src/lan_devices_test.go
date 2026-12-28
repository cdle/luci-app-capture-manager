package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParseDHCPLeasesAndNeighbors(t *testing.T) {
	now := time.Unix(2_000_000_000, 0)
	leases := `2000000100 02:11:22:33:44:55 192.0.2.10 workstation *
2000000200 02:11:22:33:44:66 192.0.2.11 * client
1000000000 02:11:22:33:44:77 192.0.2.12 expired *
2000000100 ff:ff:ff:ff:ff:ff 192.0.2.13 broadcast *
badline`
	devices := parseDHCPLeases(strings.NewReader(leases), now)
	if len(devices) != 2 {
		t.Fatalf("expected 2 leases, got %d: %+v", len(devices), devices)
	}
	if devices[0].MAC != "02:11:22:33:44:55" || devices[0].Name != "workstation" || devices[0].IP != "192.0.2.10" {
		t.Fatalf("unexpected first lease: %+v", devices[0])
	}
	if devices[1].Name != "" || devices[1].Sources[0] != "dhcp" {
		t.Fatalf("wildcard hostname not normalized: %+v", devices[1])
	}

	arp := `IP address       HW type     Flags       HW address            Mask     Device
192.0.2.10       0x1         0x2         02:11:22:33:44:55     *        br-lan
192.0.2.20       0x1         0x2         00:00:00:00:00:00     *        br-lan
192.0.2.30       0x1         0x2         ff:ff:ff:ff:ff:ff     *        br-lan
192.0.2.40       0x1         0x0         02:11:22:33:44:99     *        br-lan
`
	neighbors := parseARP(strings.NewReader(arp))
	if len(neighbors) != 2 || neighbors[0].IP != "192.0.2.10" || neighbors[1].IP != "192.0.2.40" {
		t.Fatalf("unexpected ARP parse: %+v", neighbors)
	}

	neigh := `192.0.2.10 dev br-lan lladdr 02:11:22:33:44:55 REACHABLE
192.0.2.50 dev br-lan lladdr 02:11:22:33:44:88 STALE
fe80::1 dev br-lan lladdr 02:11:22:33:44:99 STALE
192.0.2.60 dev br-lan FAILED
192.0.2.70 dev br-lan lladdr 00:00:00:00:00:00 PERMANENT
`
	parsedNeigh := parseIPNeigh(strings.NewReader(neigh))
	if len(parsedNeigh) != 3 || parsedNeigh[1].IP != "192.0.2.50" || parsedNeigh[2].IP != "fe80::1" {
		t.Fatalf("unexpected ip neigh parse: %+v", parsedNeigh)
	}
}

func TestMergeLanDevicesCombinesSourcesAndSorts(t *testing.T) {
	leases := []lanDevice{
		{MAC: "02:11:22:33:44:55", Name: "alpha", IP: "192.0.2.10", IPs: []string{"192.0.2.10"}, Sources: []string{"dhcp"}},
		{MAC: "02:11:22:33:44:66", Name: "beta", IP: "192.0.2.11", IPs: []string{"192.0.2.11", "fe80::2"}, Sources: []string{"dhcp"}},
	}
	neighbors := []lanDevice{
		{MAC: "02:11:22:33:44:55", IP: "192.0.2.10", IPs: []string{"192.0.2.10"}, Sources: []string{"neighbor"}},
		{MAC: "02:11:22:33:44:77", IP: "192.0.2.12", IPs: []string{"fe80::3", "192.0.2.12"}, Sources: []string{"neighbor"}},
	}
	merged := mergeLanDevices(leases, neighbors)
	if len(merged) != 3 {
		t.Fatalf("unexpected merged count: %+v", merged)
	}
	if merged[0].Name != "alpha" || merged[0].IP != "192.0.2.10" ||
		strings.Join(merged[0].Sources, ",") != "dhcp,neighbor" || len(merged[0].IPs) != 1 {
		t.Fatalf("merge did not deduplicate or keep DHCP name: %+v", merged[0])
	}
	if merged[1].Name != "beta" || merged[1].IP != "192.0.2.11" {
		t.Fatalf("IPv4 address was not preferred: %+v", merged[1])
	}
	if merged[2].Name != "" || merged[2].IP != "192.0.2.12" {
		t.Fatalf("neighbor-only IPv4 preference failed: %+v", merged[2])
	}
}

func TestMergeLanDevicesLimitsAndNormalizesNames(t *testing.T) {
	if cleanDeviceName(`"quoted"`) != "quoted" || cleanDeviceName("*") != "" || cleanDeviceName("  *  ") != "" {
		t.Fatal("hostname normalization failed")
	}
	var many []lanDevice
	for index := 0; index < maxLanDevices+10; index++ {
		mac := fmt.Sprintf("02:11:22:33:%02x:%02x", index/256, index%256)
		many = append(many, lanDevice{MAC: mac, IP: "192.0.2.1", IPs: []string{"192.0.2.1"}})
	}
	if got := len(mergeLanDevices(many)); got != maxLanDevices {
		t.Fatalf("expected cap %d, got %d", maxLanDevices, got)
	}
}

func TestAppCallRoutesLanDevices(t *testing.T) {
	result, err := (&app{}).call(context.Background(), request{Action: "lan_devices"})
	if err != nil {
		t.Fatalf("lan_devices call failed: %v", err)
	}
	payload, ok := result.(map[string]any)
	if !ok {
		t.Fatalf("lan_devices returned %T", result)
	}
	if _, ok := payload["devices"]; !ok {
		t.Fatalf("lan_devices payload lacks devices: %+v", payload)
	}
}
