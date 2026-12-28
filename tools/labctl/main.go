package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type headerList []string

func (headers *headerList) String() string {
	return strings.Join(*headers, ", ")
}

func (headers *headerList) Set(value string) error {
	*headers = append(*headers, value)
	return nil
}

func certificatePool(paths string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for _, path := range strings.Split(paths, ",") {
		if strings.TrimSpace(path) == "" {
			continue
		}
		data, err := os.ReadFile(strings.TrimSpace(path))
		if err != nil {
			return nil, err
		}
		if !pool.AppendCertsFromPEM(data) {
			return nil, errors.New("invalid CA file")
		}
	}
	return pool, nil
}

func apiRequest(target, method, body string, headers http.Header, timeout time.Duration) (int, string, http.Header, int64, error) {
	client := &http.Client{Timeout: timeout}
	start := time.Now()
	request, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		return 0, "", nil, 0, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	for name, values := range headers {
		if strings.EqualFold(name, "Host") && len(values) > 0 {
			request.Host = values[len(values)-1]
			continue
		}
		request.Header.Del(name)
		for _, value := range values {
			request.Header.Add(name, value)
		}
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, "", nil, time.Since(start).Milliseconds(), err
	}
	defer response.Body.Close()
	responseHeaders := response.Header.Clone()
	data, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	return response.StatusCode, string(data), responseHeaders, time.Since(start).Milliseconds(), err
}

func headerMap(headers http.Header) map[string]string {
	result := map[string]string{}
	for name, values := range headers {
		if len(values) == 0 {
			continue
		}
		result[strings.ToLower(name)] = strings.Join(values, ", ")
	}
	return result
}

func certIssuer(connect, serverName, caFile string, timeout time.Duration) (string, string, error) {
	pool, err := certificatePool(caFile)
	if err != nil {
		return "", "", err
	}
	if _, _, err := net.SplitHostPort(connect); err != nil {
		return "", "", err
	}
	dialer := &net.Dialer{Timeout: timeout}
	connection, err := tls.DialWithDialer(dialer, "tcp4", connect, &tls.Config{
		RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		return "", "", err
	}
	defer connection.Close()
	state := connection.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return "", "", errors.New("no peer certificate")
	}
	leaf := state.PeerCertificates[0]
	return leaf.Issuer.CommonName, leaf.Subject.CommonName, nil
}

func jsonOut(value any) {
	_ = json.NewEncoder(os.Stdout).Encode(value)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: labctl api|api-wait-cert|wait-cert|wait-table|signal-table|load ...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "rpc":
		flags := flag.NewFlagSet("rpc", flag.ExitOnError)
		base := flags.String("base", "http://127.0.0.1:8080/ubus", "LuCI ubus RPC endpoint")
		session := flags.String("session", "", "LuCI session id")
		object := flags.String("object", "capture-manager", "ubus object")
		method := flags.String("method", "", "ubus method")
		args := flags.String("args", "{}", "JSON method arguments")
		timeout := flags.Duration("timeout", 40*time.Second, "request timeout")
		flags.Parse(os.Args[2:])
		if *method == "" || *session == "" || !json.Valid([]byte(*args)) {
			fmt.Fprintln(os.Stderr, "method, session and valid JSON args are required")
			os.Exit(2)
		}
		payload, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "call",
			"params": []any{*session, *object, *method, json.RawMessage(*args)},
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		status, reply, _, _, requestErr := apiRequest(*base, http.MethodPost, string(payload), nil, *timeout)
		if requestErr != nil {
			jsonOut(map[string]any{"error": errorText(requestErr)})
			os.Exit(1)
		}
		var frame struct {
			Result []json.RawMessage `json:"result"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal([]byte(reply), &frame) != nil {
			jsonOut(map[string]any{"error": "invalid RPC reply", "http_status": status})
			os.Exit(1)
		}
		if frame.Error != nil {
			jsonOut(map[string]any{"error": frame.Error.Message, "rpc_code": frame.Error.Code, "http_status": status})
			os.Exit(1)
		}
		code := 0
		if len(frame.Result) > 0 {
			if json.Unmarshal(frame.Result[0], &code) != nil {
				jsonOut(map[string]any{"error": "invalid RPC status", "http_status": status, "reply": reply})
				os.Exit(1)
			}
		}
		if code != 0 {
			jsonOut(map[string]any{"error": ubusStatusText(code), "code": code})
			os.Exit(1)
		}
		if len(frame.Result) > 1 && string(frame.Result[1]) != "null" {
			var value any
			if json.Unmarshal(frame.Result[1], &value) == nil {
				jsonOut(value)
				return
			}
		}
		jsonOut(map[string]any{})
	case "api":
		flags := flag.NewFlagSet("api", flag.ExitOnError)
		target := flags.String("url", "http://127.0.0.1:18090/api", "API URL")
		body := flags.String("body", "", "JSON body")
		method := flags.String("method", http.MethodPost, "HTTP method")
		var headers headerList
		flags.Var(&headers, "header", "extra request header (repeatable)")
		timeout := flags.Duration("timeout", 10*time.Second, "request timeout")
		flags.Parse(os.Args[2:])
		requestHeaders := http.Header{}
		for _, header := range headers {
			name, value, found := strings.Cut(header, ":")
			if !found || strings.TrimSpace(name) == "" {
				continue
			}
			requestHeaders.Add(strings.TrimSpace(name), strings.TrimSpace(value))
		}
		status, reply, responseHeaders, duration, err := apiRequest(*target, strings.ToUpper(*method), *body, requestHeaders, *timeout)
		jsonOut(map[string]any{"status": status, "duration_ms": duration, "headers": headerMap(responseHeaders),
			"response": strings.TrimSpace(reply), "error": errorText(err)})
		if err != nil || status >= 400 {
			os.Exit(1)
		}
	case "wait-cert":
		flags := flag.NewFlagSet("wait-cert", flag.ExitOnError)
		connect := flags.String("connect", "", "TCP target")
		serverName := flags.String("server-name", "", "TLS SNI")
		ca := flags.String("ca", "", "comma-separated CA files")
		want := flags.String("issuer", "", "expected issuer CN")
		timeout := flags.Duration("timeout", 5*time.Second, "wait timeout")
		interval := flags.Duration("interval", 10*time.Millisecond, "poll interval")
		flags.Parse(os.Args[2:])
		start := time.Now()
		for {
			issuer, subject, err := certIssuer(*connect, *serverName, *ca, minDuration(time.Second, *timeout))
			if err == nil && issuer == *want {
				jsonOut(map[string]any{"ok": true, "elapsed_ms": time.Since(start).Milliseconds(), "issuer": issuer, "subject": subject})
				return
			}
			if time.Since(start) >= *timeout {
				jsonOut(map[string]any{"ok": false, "elapsed_ms": time.Since(start).Milliseconds(), "issuer": issuer, "error": errorText(err)})
				os.Exit(1)
			}
			time.Sleep(*interval)
		}
	case "api-wait-cert":
		flags := flag.NewFlagSet("api-wait-cert", flag.ExitOnError)
		target := flags.String("url", "http://127.0.0.1:18090/api", "API URL")
		body := flags.String("body", "", "JSON body")
		connect := flags.String("connect", "", "TCP target")
		serverName := flags.String("server-name", "", "TLS SNI")
		ca := flags.String("ca", "", "comma-separated CA files")
		want := flags.String("issuer", "", "expected issuer CN")
		timeout := flags.Duration("timeout", 5*time.Second, "wait timeout")
		interval := flags.Duration("interval", 10*time.Millisecond, "poll interval")
		flags.Parse(os.Args[2:])
		status, reply, _, apiMS, err := apiRequest(*target, http.MethodPost, *body, nil, *timeout)
		if err != nil || status >= 400 {
			jsonOut(map[string]any{"ok": false, "api_ms": apiMS, "status": status, "response": strings.TrimSpace(reply), "error": errorText(err)})
			os.Exit(1)
		}
		start := time.Now()
		for {
			issuer, subject, certErr := certIssuer(*connect, *serverName, *ca, minDuration(time.Second, *timeout))
			if certErr == nil && issuer == *want {
				jsonOut(map[string]any{"ok": true, "api_ms": apiMS, "effect_ms": time.Since(start).Milliseconds(),
					"total_ms": apiMS + time.Since(start).Milliseconds(), "issuer": issuer, "subject": subject,
					"response": strings.TrimSpace(reply)})
				return
			}
			if time.Since(start) >= *timeout {
				jsonOut(map[string]any{"ok": false, "api_ms": apiMS, "effect_ms": time.Since(start).Milliseconds(),
					"issuer": issuer, "error": errorText(certErr), "response": strings.TrimSpace(reply)})
				os.Exit(1)
			}
			time.Sleep(*interval)
		}
	case "wait-table":
		flags := flag.NewFlagSet("wait-table", flag.ExitOnError)
		present := flags.Bool("present", true, "wait for table present")
		timeout := flags.Duration("timeout", 5*time.Second, "wait timeout")
		interval := flags.Duration("interval", 5*time.Millisecond, "poll interval")
		flags.Parse(os.Args[2:])
		start := time.Now()
		ok := waitTable(*present, *timeout, *interval)
		jsonOut(map[string]any{"ok": ok, "elapsed_ms": time.Since(start).Milliseconds(), "present": *present})
		if !ok {
			os.Exit(1)
		}
	case "signal-table":
		flags := flag.NewFlagSet("signal-table", flag.ExitOnError)
		pid := flags.Int("pid", 0, "process id")
		sigName := flags.String("signal", "HUP", "HUP or TERM")
		present := flags.Bool("present", false, "expected presence after signal")
		timeout := flags.Duration("timeout", 5*time.Second, "wait timeout")
		interval := flags.Duration("interval", 5*time.Millisecond, "poll interval")
		flags.Parse(os.Args[2:])
		signalValue := syscall.SIGHUP
		if strings.ToUpper(*sigName) == "TERM" {
			signalValue = syscall.SIGTERM
		}
		start := time.Now()
		if err := syscall.Kill(*pid, signalValue); err != nil {
			jsonOut(map[string]any{"ok": false, "error": err.Error()})
			os.Exit(1)
		}
		ok := waitTable(*present, *timeout, *interval)
		jsonOut(map[string]any{"ok": ok, "elapsed_ms": time.Since(start).Milliseconds(), "present": *present, "pid": *pid})
		if !ok {
			os.Exit(1)
		}
	case "load":
		flags := flag.NewFlagSet("load", flag.ExitOnError)
		target := flags.String("url", "https://capture.example.test/load", "URL")
		connect := flags.String("connect", "upstream.example.test:443", "TCP destination")
		ca := flags.String("ca", "", "comma-separated CA files")
		cookie := flags.String("cookie", "", "Cookie header sent with each request")
		stopFile := flags.String("stop-file", "/tmp/load.stop", "stop file")
		outFile := flags.String("out", "/tmp/load.jsonl", "output file")
		interval := flags.Duration("interval", 50*time.Millisecond, "interval between requests")
		timeout := flags.Duration("timeout", 2*time.Second, "request timeout")
		flags.Parse(os.Args[2:])
		runLoad(*target, *connect, *ca, *cookie, *stopFile, *outFile, *interval, *timeout)
	default:
		fmt.Fprintln(os.Stderr, "unknown subcommand")
		os.Exit(2)
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func ubusStatusText(code int) string {
	switch code {
	case 0:
		return "Command OK"
	case 1:
		return "Invalid command"
	case 2:
		return "Invalid argument"
	case 3:
		return "Method not found"
	case 4:
		return "Resource not found"
	case 5:
		return "No data received"
	case 6:
		return "Permission denied"
	case 7:
		return "Request timeout"
	case 8:
		return "Not supported"
	case 9:
		return "Unspecified error"
	case 10:
		return "Connection lost"
	default:
		return "Unknown error code"
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func waitTable(present bool, timeout, interval time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		err := exec.Command("nft", "list", "table", "inet", "capture_manager").Run()
		isPresent := err == nil
		if isPresent == present {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(interval)
	}
}

func runLoad(target, connect, ca, cookie, stopFile, outFile string, interval, timeout time.Duration) {
	pool, err := certificatePool(ca)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed.Host == "" {
		fmt.Fprintln(os.Stderr, "invalid URL")
		os.Exit(1)
	}
	serverName := parsed.Hostname()
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, ForceAttemptHTTP2: false,
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp4", connect)
		},
	}
	client := &http.Client{Transport: transport, Timeout: timeout}
	file, err := os.OpenFile(outFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer file.Close()
	writer := bufio.NewWriterSize(file, 4096)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	stopped := false
	for !stopped {
		select {
		case <-signals:
			stopped = true
			continue
		default:
		}
		if _, err := os.Stat(stopFile); err == nil {
			break
		}
		start := time.Now()
		request, _ := http.NewRequest(http.MethodGet, target, nil)
		request.Header.Set("Connection", "close")
		if cookie != "" {
			request.Header.Set("Cookie", cookie)
		}
		response, requestErr := client.Do(request)
		entry := map[string]any{"epoch_ms": start.UnixMilli(), "duration_ms": time.Since(start).Milliseconds()}
		if requestErr != nil {
			entry["ok"] = false
			entry["error"] = requestErr.Error()
		} else {
			_, _ = io.Copy(io.Discard, response.Body)
			response.Body.Close()
			entry["ok"] = response.StatusCode == http.StatusOK
			entry["status"] = response.StatusCode
			if response.TLS != nil && len(response.TLS.PeerCertificates) != 0 {
				entry["issuer"] = response.TLS.PeerCertificates[0].Issuer.CommonName
			}
		}
		line, _ := json.Marshal(entry)
		_, _ = writer.Write(append(line, '\n'))
		_ = writer.Flush()
		time.Sleep(interval)
	}
	text, _ := os.ReadFile(outFile)
	lines := strings.Split(strings.TrimSpace(string(text)), "\n")
	total, failed := 0, 0
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		total++
		var parsed map[string]any
		if json.Unmarshal([]byte(line), &parsed) == nil && parsed["ok"] != true {
			failed++
		}
	}
	jsonOut(map[string]any{"total": total, "failed": failed, "out": outFile})
}
