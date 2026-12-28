package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

const routeLocalnetState = adminDir + "/route_localnet.state"

func routeLocalnetPath(interfaceName string) string {
	return filepath.Join("/proc/sys/net/ipv4/conf", interfaceName, "route_localnet")
}

// DNAT to 127.0.0.1 requires the ingress interface to accept loopback
// destinations. Record the prior value so stop, disable and uninstall restore
// the host setting instead of leaving it behind.
func ensureRouteLocalnet(interfaceName string) error {
	if !validInterfaceName(interfaceName) {
		return errors.New("invalid LAN interface")
	}
	path := routeLocalnetPath(interfaceName)
	data, err := os.ReadFile(path)
	if err != nil {
		return errors.New("LAN interface is unavailable")
	}
	if strings.TrimSpace(string(data)) == "1" {
		return nil
	}
	if _, err := os.Stat(routeLocalnetState); errors.Is(err, os.ErrNotExist) {
		if err := writeAtomicFile(routeLocalnetState, interfaceName+" 0\n", 0600); err != nil {
			return err
		}
	}
	if err := os.WriteFile(path, []byte("1\n"), 0644); err != nil {
		return errors.New("cannot enable loopback routing for capture")
	}
	return nil
}

func restoreRouteLocalnet() error {
	data, err := os.ReadFile(routeLocalnetState)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	fields := strings.Fields(string(data))
	if len(fields) != 2 || !validInterfaceName(fields[0]) || (fields[1] != "0" && fields[1] != "1") {
		return errors.New("invalid loopback routing state")
	}
	path := routeLocalnetPath(fields[0])
	current, readErr := os.ReadFile(path)
	if readErr == nil && strings.TrimSpace(string(current)) != fields[1] {
		_ = os.WriteFile(path, []byte(fields[1]+"\n"), 0644)
	}
	return os.Remove(routeLocalnetState)
}
