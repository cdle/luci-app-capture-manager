package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	dhcpLeasesPath = "/tmp/dhcp.leases"
	procARPPath    = "/proc/net/arp"
	maxLanDevices  = 256
)

type lanDevice struct {
	MAC     string   `json:"mac"`
	Name    string   `json:"name"`
	IP      string   `json:"ip"`
	IPs     []string `json:"ips,omitempty"`
	Sources []string `json:"sources,omitempty"`
}

func cleanDeviceName(raw string) string {
	raw = strings.Trim(strings.TrimSpace(raw), `"'`)
	if raw == "" || raw == "*" {
		return ""
	}
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return ""
	}
	name := fields[0]
	if len(name) > 128 {
		name = name[:128]
	}
	return name
}

func validLeaseIP(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return ""
	}
	return ip.String()
}

// parseDHCPLeases parses the standard dnsmasq lease file:
// expiry mac ip hostname clientid.
func parseDHCPLeases(reader io.Reader, now time.Time) []lanDevice {
	var devices []lanDevice
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 1024), 64<<10)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		expiry, err := strconv.ParseInt(fields[0], 10, 64)
		if err == nil && expiry > 0 && expiry < now.Unix() {
			continue
		}
		mac, err := validMAC(fields[1])
		if err != nil {
			continue
		}
		ip := validLeaseIP(fields[2])
		if ip == "" {
			continue
		}
		devices = append(devices, lanDevice{
			MAC: mac, Name: cleanDeviceName(fields[3]), IP: ip,
			IPs: []string{ip}, Sources: []string{"dhcp"},
		})
	}
	return devices
}

// parseARP parses the kernel /proc/net/arp table.
func parseARP(reader io.Reader) []lanDevice {
	var devices []lanDevice
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 6 || fields[0] == "IP" {
			continue
		}
		ip := validLeaseIP(fields[0])
		mac, err := validMAC(fields[3])
		if ip == "" || err != nil {
			continue
		}
		devices = append(devices, lanDevice{
			MAC: mac, IP: ip, IPs: []string{ip}, Sources: []string{"neighbor"},
		})
	}
	return devices
}

// parseIPNeigh parses `ip neigh show` output, including IPv6 neighbors.
func parseIPNeigh(reader io.Reader) []lanDevice {
	var devices []lanDevice
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 1024), 64<<10)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		addr := fields[0]
		if idx := strings.LastIndex(addr, "%"); idx > 0 {
			addr = addr[:idx]
		}
		ip := validLeaseIP(addr)
		if ip == "" {
			continue
		}
		macText := ""
		for index := 1; index+1 < len(fields); index++ {
			if fields[index] == "lladdr" {
				macText = fields[index+1]
				break
			}
		}
		mac, err := validMAC(macText)
		if err != nil {
			continue
		}
		devices = append(devices, lanDevice{
			MAC: mac, IP: ip, IPs: []string{ip}, Sources: []string{"neighbor"},
		})
	}
	return devices
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func mergeLanDevices(groups ...[]lanDevice) []lanDevice {
	byMAC := map[string]*lanDevice{}
	for _, group := range groups {
		for _, candidate := range group {
			if candidate.MAC == "" {
				continue
			}
			item, found := byMAC[candidate.MAC]
			if !found {
				copyItem := candidate
				copyItem.IPs = append([]string(nil), candidate.IPs...)
				copyItem.Sources = append([]string(nil), candidate.Sources...)
				item = &copyItem
				byMAC[candidate.MAC] = item
			}
			if item.Name == "" && candidate.Name != "" {
				item.Name = candidate.Name
			}
			for _, ip := range candidate.IPs {
				if ip != "" && !containsString(item.IPs, ip) {
					item.IPs = append(item.IPs, ip)
				}
			}
			for _, source := range candidate.Sources {
				if source != "" && !containsString(item.Sources, source) {
					item.Sources = append(item.Sources, source)
				}
			}
		}
	}
	result := make([]lanDevice, 0, len(byMAC))
	for _, item := range byMAC {
		item.IP = ""
		for _, ip := range item.IPs {
			if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
				item.IP = ip
				break
			}
		}
		if item.IP == "" && len(item.IPs) > 0 {
			item.IP = item.IPs[0]
		}
		result = append(result, *item)
	}
	sort.SliceStable(result, func(left, right int) bool {
		lname, rname := strings.ToLower(result[left].Name), strings.ToLower(result[right].Name)
		if lname != rname {
			if lname == "" {
				return false
			}
			if rname == "" {
				return true
			}
			return lname < rname
		}
		if result[left].IP != result[right].IP {
			return result[left].IP < result[right].IP
		}
		return result[left].MAC < result[right].MAC
	})
	if len(result) > maxLanDevices {
		result = result[:maxLanDevices]
	}
	return result
}

func ipNeighOutput(ctx context.Context) []byte {
	for _, command := range []string{"ip", "/sbin/ip", "/usr/sbin/ip"} {
		path, err := exec.LookPath(command)
		if err != nil {
			continue
		}
		runCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		output, err := exec.CommandContext(runCtx, path, "neigh", "show").Output()
		cancel()
		if err == nil {
			return output
		}
	}
	return nil
}

func collectLanDevices(ctx context.Context) map[string]any {
	var leases, neighbors []lanDevice
	if data, err := os.ReadFile(dhcpLeasesPath); err == nil {
		leases = parseDHCPLeases(bytes.NewReader(data), time.Now())
	}
	if data, err := os.ReadFile(procARPPath); err == nil {
		neighbors = append(neighbors, parseARP(bytes.NewReader(data))...)
	}
	if data := ipNeighOutput(ctx); len(data) > 0 {
		neighbors = append(neighbors, parseIPNeigh(bytes.NewReader(data))...)
	}
	devices := mergeLanDevices(leases, neighbors)
	return map[string]any{"devices": devices}
}
