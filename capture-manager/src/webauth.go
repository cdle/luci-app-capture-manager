package main

import (
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

const minMCPTokenBytes = 12

func splitHostHeader(raw string) (host, port string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		host = strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
		return host, p
	}
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		return strings.TrimSuffix(strings.ToLower(strings.Trim(raw, "[]")), "."), ""
	}
	if ip := net.ParseIP(raw); ip != nil {
		return strings.TrimSuffix(strings.ToLower(raw), "."), ""
	}
	if strings.Contains(raw, ":") {
		return "", ""
	}
	return strings.TrimSuffix(strings.ToLower(raw), "."), ""
}

func isLocalManagementHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			return true
		}
		addrs, err := net.InterfaceAddrs()
		if err == nil {
			for _, address := range addrs {
				value, _, splitErr := net.ParseCIDR(address.String())
				if splitErr == nil && value.Equal(ip) {
					return true
				}
			}
		}
		return false
	}
	hostname, err := os.Hostname()
	if err != nil {
		return false
	}
	hostname = strings.TrimSuffix(strings.ToLower(hostname), ".")
	return hostname != "" && (host == hostname || strings.HasPrefix(host, hostname+"."))
}

// The management HTTP listener is bound to loopback and only serves /mcp.
// Host/Origin checks still reject DNS-rebinding style requests.
func isAllowedManagementRequest(incoming *http.Request) bool {
	host, port := splitHostHeader(incoming.Host)
	if host == "" || (port != "" && !validPort(port)) || !isLocalManagementHost(host) {
		return false
	}
	origin := strings.TrimSpace(incoming.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return false
	}
	return isLocalManagementHost(parsed.Hostname())
}

func writeMCPUnauthorized(writer http.ResponseWriter) {
	writer.Header().Set("WWW-Authenticate", `Bearer realm="capture-manager"`)
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(writer).Encode(map[string]string{"error": "MCP bearer token required"})
}

func (service *app) authorizeMCP(writer http.ResponseWriter, incoming *http.Request, cfg *config) bool {
	if !cfg.AuthEnabled {
		return true
	}
	header := strings.TrimSpace(incoming.Header.Get("Authorization"))
	const prefix = "bearer "
	if len(header) > len(prefix) && strings.EqualFold(header[:len(prefix)], prefix) {
		token := strings.TrimSpace(header[len(prefix):])
		if len(cfg.MCPToken) >= minMCPTokenBytes && subtle.ConstantTimeCompare([]byte(token), []byte(cfg.MCPToken)) == 1 {
			return true
		}
	}
	writeMCPUnauthorized(writer)
	return false
}
