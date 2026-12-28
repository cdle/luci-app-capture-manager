package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestManagementHostAndOriginChecks(t *testing.T) {
	if host, port := splitHostHeader("localhost:18090"); host != "localhost" || port != "18090" {
		t.Fatalf("host split failed: %q %q", host, port)
	}
	if host, port := splitHostHeader("[::1]:18091"); host != "::1" || port != "18091" {
		t.Fatalf("IPv6 host split failed: %q %q", host, port)
	}
	if host, port := splitHostHeader("127.0.0.1"); host != "127.0.0.1" || port != "" {
		t.Fatalf("portless host split failed: %q %q", host, port)
	}
	if !isLocalManagementHost("localhost") || !isLocalManagementHost("127.0.0.1") || !isLocalManagementHost("::1") {
		t.Fatal("loopback host was rejected")
	}
	if name, err := os.Hostname(); err == nil && name != "" && !isLocalManagementHost(name) {
		t.Fatal("local hostname was rejected")
	}
	if isLocalManagementHost("other.test") || isLocalManagementHost("192.0.2.10") {
		t.Fatal("external host was accepted")
	}
	for _, test := range []struct {
		host, origin string
		want         bool
	}{
		{"127.0.0.1:18090", "", true},
		{"localhost", "http://localhost:18090", true},
		{"127.0.0.1:18090", "http://other.test", false},
		{"other.test:18090", "", false},
		{"127.0.0.1:70000", "", false},
	} {
		incoming := httptest.NewRequest(http.MethodGet, "http://"+test.host+"/", nil)
		if test.origin != "" {
			incoming.Header.Set("Origin", test.origin)
		}
		if got := isAllowedManagementRequest(incoming); got != test.want {
			t.Errorf("host=%s origin=%s: got %v want %v", test.host, test.origin, got, test.want)
		}
	}
}

func TestMCPBearerAuthentication(t *testing.T) {
	service := &app{}
	token := testSecret(t)
	cfg := &config{AuthEnabled: true, MCPToken: token}
	for _, header := range []string{"", "Bearer " + token + "x", "Bearer wrong-token", "bearer wrong-token", "Bearer"} {
		request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18090/mcp", nil)
		if header != "" {
			request.Header.Set("Authorization", header)
		}
		response := httptest.NewRecorder()
		if service.authorizeMCP(response, request, cfg) || response.Code != http.StatusUnauthorized ||
			strings.TrimSpace(response.Body.String()) != `{"error":"MCP bearer token required"}` {
			t.Fatalf("invalid MCP credential %q was accepted or leaked details: %d %s", header, response.Code, response.Body.String())
		}
	}
	valid := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18090/mcp", nil)
	valid.Header.Set("Authorization", "Bearer "+token)
	if response := httptest.NewRecorder(); !service.authorizeMCP(response, valid, cfg) {
		t.Fatal("valid MCP token was rejected")
	}
	open := &config{AuthEnabled: false}
	if response := httptest.NewRecorder(); !service.authorizeMCP(response, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18090/mcp", nil), open) {
		t.Fatal("auth_enabled=0 did not allow loopback MCP requests")
	}
	missing := &config{AuthEnabled: true}
	if response := httptest.NewRecorder(); service.authorizeMCP(response, valid, missing) || response.Code != http.StatusUnauthorized {
		t.Fatal("missing configured MCP token must deny requests")
	}
}
