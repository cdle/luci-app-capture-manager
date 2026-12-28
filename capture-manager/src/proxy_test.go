package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func authorityForTest(t *testing.T) *certificateAuthority {
	t.Helper()
	directory := t.TempDir()
	if err := generateCaptureAuthority(directory); err != nil {
		t.Fatal(err)
	}
	authority, err := newCertificateAuthority(filepath.Join(directory, "ca.pem"), filepath.Join(directory, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	return authority
}

func discardLogger(t *testing.T) *log.Logger {
	t.Helper()
	writer, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	return log.New(writer, "", 0)
}

func startTLSUpstream(t *testing.T, certificate tls.Certificate, handler http.Handler) string {
	t.Helper()
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 2 * time.Second}
	go func() {
		_ = server.Serve(tls.NewListener(raw, &tls.Config{
			Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12,
		}))
	}()
	t.Cleanup(func() { _ = server.Close() })
	return raw.Addr().String()
}

func startTestProxyDevice(t *testing.T, state *engine, authority *certificateAuthority, item device, target string) (*proxyManager, string) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	manager := newTestProxyManager(state, authority, discardLogger(t), target)
	manager.listeners[item.ID] = &deviceListener{listener: listener, port: listener.Addr().(*net.TCPAddr).Port}
	manager.devices[item.ID] = item
	go manager.serveDevice(item.ID, listener)
	return manager, listener.Addr().String()
}

func TestCaptureProxyDecryptsSelectedSNIAndStoresFlow(t *testing.T) {
	authority := authorityForTest(t)
	upstreamCertificate, err := authority.certificateFor("api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	target := startTLSUpstream(t, *upstreamCertificate, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("X-Upstream", "yes")
		writer.WriteHeader(203)
		_, _ = io.WriteString(writer, "captured-body")
	}))
	state := testEngine(t)
	output, err := state.call(context.Background(), request{Action: "create_device", Name: stringPtr("client"),
		MACs: stringPtr("aa:bb:cc:dd:ee:01"), Domains: stringPtr("*.example.test")})
	if err != nil {
		t.Fatal(err)
	}
	item := output.(device)
	_, address := startTestProxyDevice(t, state, authority, item, target)

	conn, err := tls.Dial("tcp", address, &tls.Config{ServerName: "api.example.test",
		InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("selected SNI handshake failed: %v", err)
	}
	leaf := conn.ConnectionState().PeerCertificates[0]
	if leaf.Issuer.CommonName != authority.certificate.Subject.CommonName {
		t.Fatalf("client did not receive a capture CA certificate: issuer=%s", leaf.Issuer.CommonName)
	}
	httpRequest, _ := http.NewRequest(http.MethodGet, "https://api.example.test/demo", nil)
	if err = httpRequest.Write(conn); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), httpRequest)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	conn.Close()
	if response.StatusCode != 203 || string(body) != "captured-body" || response.Header.Get("X-Upstream") != "yes" {
		t.Fatalf("unexpected response: %d %s", response.StatusCode, body)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		flows, queryErr := state.db.flows(context.Background(), request{Limit: 10})
		if queryErr != nil {
			t.Fatal(queryErr)
		}
		if len(flows) == 1 {
			event := flows[0]
			if !event.Decrypted || event.Host != "api.example.test" || event.Method != "GET" ||
				event.Path != "/demo" || event.Status != 203 || event.ResponseBody != "captured-body" ||
				event.ResponseHeaders["x-upstream"] != "yes" {
				t.Fatalf("unexpected flow %+v", event)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("flow missing")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCaptureProxyDecodesCompressedResponsesAndKeepsHeaders(t *testing.T) {
	authority := authorityForTest(t)
	upstreamCertificate, err := authority.certificateFor("compressed.example.test")
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"token":"secret","beans":42}`)
	target := startTLSUpstream(t, *upstreamCertificate, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Cookie") != "pt_key=test-key; pt_pin=test-pin" {
			t.Errorf("upstream did not receive the original cookie")
		}
		if request.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("upstream did not receive the original authorization header")
		}
		writer.Header().Set("Content-Encoding", "gzip")
		var buffer bytes.Buffer
		gzipWriter := gzip.NewWriter(&buffer)
		if _, err := gzipWriter.Write(payload); err != nil {
			t.Errorf("gzip failed: %v", err)
		}
		if err := gzipWriter.Close(); err != nil {
			t.Errorf("gzip close failed: %v", err)
		}
		writer.Header().Set("Content-Length", strconv.Itoa(buffer.Len()))
		_, _ = writer.Write(buffer.Bytes())
	}))
	state := testEngine(t)
	scriptValue, err := state.call(context.Background(), request{Action: "create_script",
		Name: stringPtr("report"), Code: stringPtr(`(function(){ if(flow.req_headers.cookie !== "pt_key=test-key; pt_pin=test-pin" ||
			flow.resp_body !== '{"token":"secret","beans":42}') throw new Error("flow content mismatch");
			return "ok"; })();`)})
	if err != nil {
		t.Fatal(err)
	}
	output, err := state.call(context.Background(), request{Action: "create_device", Name: stringPtr("client"),
		MACs: stringPtr("02:00:00:00:00:04"), Domains: stringPtr("compressed.example.test")})
	if err != nil {
		t.Fatal(err)
	}
	item := output.(device)
	_, address := startTestProxyDevice(t, state, authority, item, target)
	connection, err := tls.Dial("tcp", address, &tls.Config{ServerName: "compressed.example.test",
		InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("selected handshake failed: %v", err)
	}
	httpRequest, _ := http.NewRequest(http.MethodGet, "https://compressed.example.test/load", nil)
	httpRequest.Header.Set("Cookie", "pt_key=test-key; pt_pin=test-pin")
	httpRequest.Header.Set("Authorization", "Bearer token")
	if err = httpRequest.Write(connection); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), httpRequest)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	connection.Close()
	if !bytes.Equal(body, payload) {
		t.Fatalf("client received altered body: %q", body)
	}
	scriptID := scriptValue.(script).ID
	deadline := time.Now().Add(3 * time.Second)
	for {
		runs, runsErr := state.db.runs(context.Background(), scriptID, 1)
		if runsErr != nil {
			t.Fatal(runsErr)
		}
		if len(runs) == 1 {
			if !runs[0].OK || runs[0].Result != "ok" {
				t.Fatalf("script did not read real cookie/body: %#v", runs[0])
			}
			break
		}
		flows, queryErr := state.db.flows(context.Background(), request{Limit: 10})
		if queryErr != nil {
			t.Fatal(queryErr)
		}
		if len(flows) == 1 {
			event := flows[0]
			if event.RequestHeaders["cookie"] != "pt_key=test-key; pt_pin=test-pin" ||
				event.RequestHeaders["authorization"] != "Bearer token" ||
				event.ResponseBody != string(payload) || event.Status != 200 {
				t.Fatalf("flow did not preserve real headers/body: %+v", event)
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("compressed flow/script run missing: flows=%d runs=%d", len(flows), len(runs))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCaptureProxyScriptReportsRealFlowAfterClientDisconnect(t *testing.T) {
	authority := authorityForTest(t)
	upstreamCertificate, err := authority.certificateFor("report.example.test")
	if err != nil {
		t.Fatal(err)
	}
	const cookie = "pt_key=synthetic_test; pt_pin=lab"
	target := startTLSUpstream(t, *upstreamCertificate, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Cookie") != cookie {
			t.Errorf("upstream did not receive the original cookie")
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"beans":42,"pin":"lab"}`)
	}))
	baseURL, received := startReportReceiver(t, 150*time.Millisecond)
	code := fmt.Sprintf(`
		(function(){
			const payload = {
				kind: "synthetic",
				host: flow.host,
				cookie: %q,
				beans: JSON.parse(flow.resp_body).beans
			};
			return $httpClient.post({url: %q, body: payload, timeout_ms: 2000},
				function(err, response, data) {
					if (err) throw new Error("report failed: " + err);
					return JSON.parse(data).ok ? "reported" : "failed";
				});
		})();`, cookie, baseURL+"/report")
	state := testEngine(t)
	scriptValue, err := state.call(context.Background(), request{Action: "create_script",
		Name: stringPtr("report"), Code: &code, Domains: stringPtr("report.example.test"), Enabled: boolPtr(true)})
	if err != nil {
		t.Fatal(err)
	}
	output, err := state.call(context.Background(), request{Action: "create_device", Name: stringPtr("client"),
		MACs: stringPtr("02:00:00:00:00:04"), Domains: stringPtr("report.example.test")})
	if err != nil {
		t.Fatal(err)
	}
	item := output.(device)
	_, address := startTestProxyDevice(t, state, authority, item, target)
	connection, err := tls.Dial("tcp", address, &tls.Config{ServerName: "report.example.test",
		InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("selected handshake failed: %v", err)
	}
	httpRequest, _ := http.NewRequest(http.MethodGet, "https://report.example.test/beans", nil)
	httpRequest.Header.Set("Cookie", cookie)
	if err = httpRequest.Write(connection); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), httpRequest)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	connection.Close()
	if response.StatusCode != http.StatusOK || string(body) != `{"beans":42,"pin":"lab"}` {
		t.Fatalf("unexpected selected response: %d %s", response.StatusCode, body)
	}
	report := awaitReport(t, received)
	var payload map[string]any
	if report.Method != http.MethodPost || report.Path != "/report" || json.Unmarshal(report.Body, &payload) != nil ||
		payload["kind"] != "synthetic" || payload["host"] != "report.example.test" ||
		payload["cookie"] != cookie || payload["beans"] != float64(42) {
		t.Fatalf("unexpected local report: %+v body=%s", report, report.Body)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		runs, queryErr := state.db.runs(context.Background(), scriptValue.(script).ID, 5)
		if queryErr != nil {
			t.Fatal(queryErr)
		}
		if len(runs) == 1 {
			if !runs[0].OK || runs[0].Result != "reported" || runs[0].Error != "" || runs[0].FlowID == 0 {
				t.Fatalf("unexpected script run: %+v", runs[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("script run missing")
		}
		time.Sleep(10 * time.Millisecond)
	}
	flows, err := state.db.flows(context.Background(), request{Limit: 10})
	if err != nil || len(flows) != 1 || !flows[0].Decrypted ||
		flows[0].RequestHeaders["cookie"] != cookie ||
		flows[0].ResponseBody != `{"beans":42,"pin":"lab"}` {
		t.Fatalf("unexpected stored flow: %+v %v", flows, err)
	}
}

func TestCaptureProxyForwardsNonSelectedSNI(t *testing.T) {
	authority := authorityForTest(t)
	upstreamAuthority := authorityForTest(t)
	upstreamCertificate, err := upstreamAuthority.certificateFor("pinned.example.test")
	if err != nil {
		t.Fatal(err)
	}
	received := make(chan struct{}, 1)
	target := startTLSUpstream(t, *upstreamCertificate, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(204)
		received <- struct{}{}
	}))
	state := testEngine(t)
	output, err := state.call(context.Background(), request{Action: "create_device", Name: stringPtr("client"),
		MACs: stringPtr("02:00:00:00:00:02"), Domains: stringPtr("allowed.example.test")})
	if err != nil {
		t.Fatal(err)
	}
	item := output.(device)
	_, address := startTestProxyDevice(t, state, authority, item, target)

	conn, err := tls.Dial("tcp4", address, &tls.Config{
		ServerName: "pinned.example.test", InsecureSkipVerify: true, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	leaf := conn.ConnectionState().PeerCertificates[0]
	if string(leaf.Raw) != string(upstreamCertificate.Certificate[0]) {
		t.Fatal("non-selected TLS connection did not pass through the upstream certificate unchanged")
	}
	httpRequest, _ := http.NewRequest(http.MethodGet, "https://pinned.example.test/", nil)
	if err = httpRequest.Write(conn); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), httpRequest)
	if err != nil || response.StatusCode != 204 {
		t.Fatalf("passthrough request failed: %v", err)
	}
	response.Body.Close()
	select {
	case <-received:
	case <-time.After(time.Second):
		t.Fatal("upstream did not receive passthrough request")
	}
	flows, err := state.db.flows(context.Background(), request{Limit: 10})
	if err != nil || len(flows) != 0 {
		t.Fatalf("non-selected SNI stored a flow: %+v %v", flows, err)
	}
}

func TestCACertificateAndLeaf(t *testing.T) {
	authority := authorityForTest(t)
	if err := authority.certificate.CheckSignatureFrom(authority.certificate); err != nil {
		t.Fatal("CA is not self-signed")
	}
	leaf, err := authority.certificateFor("service.example.test")
	if err != nil {
		t.Fatal(err)
	}
	parsed, parseErr := x509.ParseCertificate(leaf.Certificate[0])
	if parseErr != nil || parsed.DNSNames[0] != "service.example.test" || parsed.CheckSignatureFrom(authority.certificate) != nil {
		t.Fatalf("invalid leaf certificate: %v %v", parseErr, err)
	}
}

func TestCaptureProxyHTTPSelectiveAndPassthrough(t *testing.T) {
	authority := authorityForTest(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("X-Upstream", "yes")
		writer.WriteHeader(202)
		_, _ = io.WriteString(writer, "http-body")
	}))
	defer upstream.Close()
	target := strings.TrimPrefix(upstream.URL, "http://")
	state := testEngine(t)
	output, err := state.call(context.Background(), request{Action: "create_device", Name: stringPtr("http-client"),
		MACs: stringPtr("aa:bb:cc:dd:ee:01"), Domains: stringPtr("plain.example.test")})
	if err != nil {
		t.Fatal(err)
	}
	item := output.(device)
	_, address := startTestProxyDevice(t, state, authority, item, target)

	send := func(host string) (int, string) {
		connection, dialErr := net.DialTimeout("tcp4", address, time.Second)
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.WriteString(connection, "GET /check HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
		response, readErr := http.ReadResponse(bufio.NewReader(connection), nil)
		if readErr != nil {
			t.Fatal(readErr)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		return response.StatusCode, string(body)
	}
	if status, body := send("plain.example.test"); status != 202 || body != "http-body" {
		t.Fatalf("selected HTTP request failed: %d %q", status, body)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		flows, queryErr := state.db.flows(context.Background(), request{Limit: 10})
		if queryErr != nil {
			t.Fatal(queryErr)
		}
		if len(flows) == 1 {
			if flows[0].Host != "plain.example.test" || flows[0].Decrypted || flows[0].Path != "/check" ||
				flows[0].ResponseBody != "http-body" || flows[0].Status != 202 {
				t.Fatalf("unexpected HTTP flow: %+v", flows[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("selected HTTP flow missing")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if status, body := send("other.example.test"); status != 202 || body != "http-body" {
		t.Fatalf("passthrough HTTP request failed: %d %q", status, body)
	}
	time.Sleep(50 * time.Millisecond)
	flows, err := state.db.flows(context.Background(), request{Limit: 10})
	if err != nil || len(flows) != 1 {
		t.Fatalf("HTTP non-selected request was recorded: %+v %v", flows, err)
	}
}

func TestCaptureProxyStreamsLargeResponseWithoutStoringBody(t *testing.T) {
	authority := authorityForTest(t)
	upstreamCertificate, err := authority.certificateFor("large.example.test")
	if err != nil {
		t.Fatal(err)
	}
	largeBody := strings.Repeat("L", 2<<20)
	target := startTLSUpstream(t, *upstreamCertificate, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Length", "2097152")
		_, _ = io.WriteString(writer, largeBody)
	}))
	state := testEngine(t)
	output, err := state.call(context.Background(), request{Action: "create_device", Name: stringPtr("large"),
		MACs: stringPtr("aa:bb:cc:dd:ee:01"), Domains: stringPtr("large.example.test")})
	if err != nil {
		t.Fatal(err)
	}
	item := output.(device)
	_, address := startTestProxyDevice(t, state, authority, item, target)
	connection, err := tls.Dial("tcp", address, &tls.Config{ServerName: "large.example.test",
		InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	httpRequest, _ := http.NewRequest(http.MethodGet, "https://large.example.test/large", nil)
	if err = httpRequest.Write(connection); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), httpRequest)
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	connection.Close()
	if readErr != nil || len(body) != len(largeBody) {
		t.Fatalf("streamed body changed: len=%d err=%v", len(body), readErr)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		flows, queryErr := state.db.flows(context.Background(), request{Limit: 10})
		if queryErr != nil {
			t.Fatal(queryErr)
		}
		if len(flows) == 1 {
			if flows[0].ResponseBody != "" || flows[0].Status != 200 || !flows[0].Decrypted {
				t.Fatalf("large response was cached or flow metadata missing: %+v", flows[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("large flow missing")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestProxyPrepareAllocatesDistinctPortsAndPrunes(t *testing.T) {
	var base int
	for attempt := 0; attempt < 20; attempt++ {
		first, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		base = first.Addr().(*net.TCPAddr).Port
		first.Close()
		if base >= 65000 {
			continue
		}
		second, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(base+1))
		if err == nil {
			second.Close()
			break
		}
	}
	manager := newTestProxyManager(testEngine(t), nil, discardLogger(t), "127.0.0.1:1")
	manager.basePort = base
	devices := []device{
		{ID: 1, Name: "one", Enabled: true, MACs: []string{"aa:bb:cc:dd:ee:01"}, Domains: []string{"one.example.test"}},
		{ID: 2, Name: "two", Enabled: true, MACs: []string{"02:00:00:00:00:02"}, Domains: []string{"two.example.test"}},
	}
	ports := manager.prepare(devices, false)
	if len(ports) != 2 || ports[1] == ports[2] || ports[1] < base || ports[2] < base {
		t.Fatalf("expected two distinct listeners, got %#v", ports)
	}
	manager.prune(nil, true)
	if len(manager.listeners) != 0 {
		t.Fatal("retired listeners were not pruned")
	}
}

func TestProxyPassthroughPreservesMalformedTLSBytes(t *testing.T) {
	authority := authorityForTest(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer connection.Close()
				_, _ = io.Copy(connection, connection)
			}()
		}
	}()
	state := testEngine(t)
	output, err := state.call(context.Background(), request{Action: "create_device", Name: stringPtr("raw"),
		MACs: stringPtr("aa:bb:cc:dd:ee:01"), Domains: stringPtr("raw.example.test")})
	if err != nil {
		t.Fatal(err)
	}
	_, address := startTestProxyDevice(t, state, authority, output.(device), listener.Addr().String())
	connection, err := net.DialTimeout("tcp4", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
	payload := []byte{0x16, 0x03, 0x03, 0x00, 0x05, 'b', 'a', 'd', '!', '!'}
	if _, err = connection.Write(payload); err != nil {
		t.Fatal(err)
	}
	received := make([]byte, len(payload))
	if _, err = io.ReadFull(connection, received); err != nil || !bytes.Equal(received, payload) {
		t.Fatalf("malformed TLS bytes changed during passthrough: %q %v", received, err)
	}
}
