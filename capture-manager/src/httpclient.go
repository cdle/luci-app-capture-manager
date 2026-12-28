package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const (
	scriptHTTPMaxBody = 1 << 20
	scriptTimeout     = 10 * time.Second
)

var errHTTPUnavailable = errors.New("script HTTP unavailable")

type scriptHTTPClient struct {
	client *http.Client
}

func newScriptHTTPClient(rootCAs *x509.CertPool) *scriptHTTPClient {
	// Scripts are trusted administrator code and commonly report to a local
	// loopback, private LAN or link-local collector. Do not reject those
	// destinations here; old capture-manager allowed all http/https targets.
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: nil, ForceAttemptHTTP2: false, MaxIdleConns: 16, MaxIdleConnsPerHost: 2,
		IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 5 * time.Second,
		TLSClientConfig: &tls.Config{RootCAs: rootCAs, MinVersion: tls.VersionTLS12},
		DialContext:     dialer.DialContext,
	}
	return &scriptHTTPClient{client: &http.Client{Transport: transport, Timeout: scriptTimeout}}
}

func (client *scriptHTTPClient) do(ctx context.Context, method, target, body string, headers map[string]string, bodyIsJSON bool, timeout time.Duration) (string, int, map[string]string, bool, error) {
	parsed, err := url.Parse(target)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return "", 0, nil, false, errors.New("invalid script request")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if timeout > scriptTimeout {
		timeout = scriptTimeout
	}
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, method, target, reader)
	if err != nil {
		return "", 0, nil, false, errors.New("invalid script request")
	}
	hasContentType := false
	hasUserAgent := false
	for name, value := range headers {
		request.Header.Set(name, value)
		switch strings.ToLower(name) {
		case "content-type":
			hasContentType = true
		case "user-agent":
			hasUserAgent = true
		}
	}
	if bodyIsJSON && !hasContentType {
		request.Header.Set("Content-Type", "application/json")
	}
	if !hasUserAgent {
		request.Header.Set("User-Agent", "capture-manager-script/1.0")
	}
	response, err := client.client.Do(request)
	if err != nil {
		return "", 0, nil, false, scriptHTTPFailure(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, scriptHTTPMaxBody+1))
	if err != nil {
		return "", response.StatusCode, nil, false, errors.New("script response read failed")
	}
	truncated := len(data) > scriptHTTPMaxBody
	if truncated {
		data = data[:scriptHTTPMaxBody]
	}
	responseHeaders := map[string]string{}
	for name, values := range response.Header {
		joined := strings.Join(values, ", ")
		responseHeaders[name] = joined
		responseHeaders[strings.ToLower(name)] = joined
	}
	return string(data), response.StatusCode, responseHeaders, truncated, nil
}

func scriptHTTPFailure(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("script request timed out")
	}
	var netError net.Error
	if errors.As(err, &netError) && netError.Timeout() {
		return errors.New("script request timed out")
	}
	if errors.Is(err, context.Canceled) {
		return errors.New("script request canceled")
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return errors.New("script request failed: connection refused")
	}
	return errors.New("script request failed")
}
