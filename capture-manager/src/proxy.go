package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"

	"golang.org/x/net/http2"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	tlsHandshakeTimeout = 5 * time.Second
	upstreamTimeout     = 8 * time.Second
	requestTimeout      = 30 * time.Second
	idleTimeout         = 75 * time.Second
	headerLimit         = 64 << 10
	bodyLimit           = 1 << 20
	bodyStoreLimit      = 1 << 20
	maxRecordSize       = (1 << 14) + 2048
)

type deviceListener struct {
	listener  net.Listener
	listener6 net.Listener
	port      int
}

type proxyManager struct {
	transportsMu sync.Mutex
	transports   map[string]*http.Transport
	engine       *engine
	authority    *certificateAuthority
	basePort     int
	logger       *log.Logger
	logFile      *os.File

	mu        sync.Mutex
	listeners map[int64]*deviceListener
	slots     map[int64]int
	devices   map[int64]device

	testTarget string
	isTest     bool

	connMu      sync.Mutex
	activeConns int
	shutting    bool
	drained     chan struct{}
	scripts     sync.WaitGroup

	inserts  atomic.Int64
	requests atomic.Int64
	errors   atomic.Int64
}

func newProxyManager(state *engine, authority *certificateAuthority, port, logFile string) (*proxyManager, error) {
	base, err := strconv.Atoi(port)
	if err != nil || base < 1 || base > 65535 {
		return nil, errors.New("invalid proxy port")
	}
	file, err := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	return &proxyManager{
		engine: state, authority: authority, basePort: base, logger: log.New(file, "", log.LstdFlags|log.LUTC),
		logFile: file, listeners: map[int64]*deviceListener{}, slots: map[int64]int{}, devices: map[int64]device{},
	}, nil
}

func newTestProxyManager(state *engine, authority *certificateAuthority, logger *log.Logger, target string) *proxyManager {
	return &proxyManager{
		engine: state, authority: authority, logger: logger, basePort: 28180,
		listeners: map[int64]*deviceListener{}, slots: map[int64]int{}, devices: map[int64]device{},
		testTarget: target, isTest: true,
	}
}

func proxyTransport(roots *x509.CertPool) *http.Transport {
	return &http.Transport{
		Proxy: nil, ForceAttemptHTTP2: true, MaxIdleConns: 64, MaxIdleConnsPerHost: 4,
		IdleConnTimeout: idleTimeout, TLSHandshakeTimeout: tlsHandshakeTimeout, ResponseHeaderTimeout: requestTimeout,
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}},
		DialContext:     (&net.Dialer{Timeout: upstreamTimeout, KeepAlive: 30 * time.Second}).DialContext,
	}
}

func (manager *proxyManager) transport() *http.Transport {
	if manager.isTest && manager.authority != nil && manager.authority.pool != nil {
		return proxyTransport(manager.authority.pool)
	}
	return proxyTransport(nil)
}

// transportFor caches one Transport per (target, host) so upstream
// keep-alive and HTTP/2 multiplexing survive across client connections.
// Previously every connection built a fresh Transport and closed its idle
// connections on exit, forcing a new TCP+TLS handshake per request.
func (manager *proxyManager) transportFor(target, tlsHost string) *http.Transport {
	key := target + "|" + tlsHost
	manager.transportsMu.Lock()
	defer manager.transportsMu.Unlock()
	if manager.transports == nil {
		manager.transports = map[string]*http.Transport{}
	}
	if cached, found := manager.transports[key]; found {
		return cached
	}
	if len(manager.transports) >= 256 {
		for name, stale := range manager.transports {
			stale.CloseIdleConnections()
			delete(manager.transports, name)
		}
	}
	transport := manager.transport()
	transport.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		destination := target
		if destination == "" {
			destination = addr
		}
		return (&net.Dialer{Timeout: upstreamTimeout, KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp", destination)
	}
	if tlsHost != "" {
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
		transport.TLSClientConfig.ServerName = tlsHost
	}
	manager.transports[key] = transport
	return transport
}

func (manager *proxyManager) allocateSlotLocked() (int, bool) {
	used := make(map[int]bool, len(manager.slots))
	for _, slot := range manager.slots {
		used[slot] = true
	}
	for slot := 0; slot < 256; slot++ {
		port := manager.basePort + slot
		if port > 65535 {
			return 0, false
		}
		if !used[slot] {
			return slot, true
		}
	}
	return 0, false
}

// prepare binds every selected device to a stable loopback port. Retired
// listeners stay alive until prune, so DNAT removal always happens first.
func (manager *proxyManager) prepare(devices []device, paused bool) map[int64]int {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	desired := map[int64]device{}
	if !paused {
		for _, item := range devices {
			if item.Enabled && len(item.MACs) != 0 && len(item.Domains) != 0 {
				desired[item.ID] = item
			}
		}
	}
	for id, item := range desired {
		if _, found := manager.listeners[id]; found {
			manager.devices[id] = item
			continue
		}
		slot, ok := manager.allocateSlotLocked()
		if !ok {
			manager.logger.Printf("proxy port range exhausted device=%d", id)
			continue
		}
		port := manager.basePort + slot
		listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			manager.logger.Printf("listener unavailable device=%d port=%d error=%v", id, port, err)
			continue
		}
		entry := &deviceListener{listener: listener, port: port}
		if listener6, err6 := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(port))); err6 == nil {
			entry.listener6 = listener6
			go manager.serveDevice(id, listener6)
		} else {
			manager.logger.Printf("ipv6 listener unavailable device=%d port=%d error=%v", id, port, err6)
		}
		manager.listeners[id] = entry
		manager.slots[id] = slot
		manager.devices[id] = item
		go manager.serveDevice(id, listener)
	}
	ports := make(map[int64]int, len(desired))
	for id := range desired {
		if entry, found := manager.listeners[id]; found {
			ports[id] = entry.port
		}
	}
	return ports
}

func (manager *proxyManager) prune(devices []device, paused bool) {
	desired := map[int64]bool{}
	if !paused {
		for _, item := range devices {
			if item.Enabled && len(item.MACs) != 0 && len(item.Domains) != 0 {
				desired[item.ID] = true
			}
		}
	}
	manager.mu.Lock()
	var retired []*deviceListener
	for id, entry := range manager.listeners {
		if desired[id] {
			continue
		}
		retired = append(retired, entry)
		delete(manager.listeners, id)
		delete(manager.slots, id)
		delete(manager.devices, id)
	}
	manager.mu.Unlock()
	for _, entry := range retired {
		_ = entry.listener.Close()
		if entry.listener6 != nil {
			_ = entry.listener6.Close()
		}
	}
}

func (manager *proxyManager) apply(devices []device, paused bool) {
	manager.prepare(devices, paused)
	manager.prune(devices, paused)
}

func (manager *proxyManager) device(id int64) device {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	return manager.devices[id]
}

func (manager *proxyManager) close() {
	manager.connMu.Lock()
	manager.shutting = true
	manager.connMu.Unlock()
	manager.mu.Lock()
	var open []*deviceListener
	for id, entry := range manager.listeners {
		open = append(open, entry)
		delete(manager.listeners, id)
		delete(manager.slots, id)
		delete(manager.devices, id)
	}
	manager.mu.Unlock()
	for _, entry := range open {
		_ = entry.listener.Close()
		if entry.listener6 != nil {
			_ = entry.listener6.Close()
		}
	}
}

func (manager *proxyManager) closeLog() {
	if manager.logFile != nil {
		_ = manager.logFile.Close()
	}
}

func (manager *proxyManager) acquireConnection() bool {
	manager.connMu.Lock()
	defer manager.connMu.Unlock()
	if manager.shutting {
		return false
	}
	manager.activeConns++
	return true
}

func (manager *proxyManager) releaseConnection() {
	manager.connMu.Lock()
	manager.activeConns--
	if manager.activeConns == 0 && manager.drained != nil {
		close(manager.drained)
		manager.drained = nil
	}
	manager.connMu.Unlock()
}

// drain waits for active connections and in-flight scripts after listeners and
// DNAT have already been removed.
func (manager *proxyManager) drain(ctx context.Context) error {
	manager.close()
	manager.connMu.Lock()
	if manager.activeConns == 0 {
		manager.connMu.Unlock()
	} else {
		wait := make(chan struct{})
		manager.drained = wait
		manager.connMu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	done := make(chan struct{})
	go func() {
		manager.scripts.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (manager *proxyManager) serveDevice(deviceID int64, listener net.Listener) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		item := manager.device(deviceID)
		if item.ID == 0 || !manager.acquireConnection() {
			_ = connection.Close()
			continue
		}
		go func() {
			defer manager.releaseConnection()
			manager.handleConnection(connection, item)
		}()
	}
}

func (manager *proxyManager) handleConnection(incoming net.Conn, item device) {
	defer incoming.Close()
	target := manager.testTarget
	var err error
	if target == "" {
		target, err = originalDestination(incoming)
		if err != nil {
			// Some IPv6 conntrack entries refuse SO_ORIGINAL_DST. Do not
			// drop the connection: fall back to dialing the SNI/Host name.
			manager.logger.Printf("original destination unavailable device=%d error=%v, using host fallback", item.ID, err)
			target = ""
		}
	}
	_ = incoming.SetDeadline(time.Now().Add(tlsHandshakeTimeout))
	buffered := bufio.NewReaderSize(incoming, 4096)
	first, err := buffered.Peek(1)
	if err != nil || len(first) == 0 {
		return
	}
	if first[0] >= 'A' && first[0] <= 'Z' {
		manager.handleHTTP(incoming, buffered, target, item)
		return
	}
	host, payload, err := readClientHello(buffered)
	if err != nil || host == "" {
		manager.forwardRaw(incoming, buffered, payload, target, host)
		return
	}
	if !domainMatches(item.Domains, host) {
		manager.forwardRaw(incoming, buffered, payload, target, host)
		return
	}
	certificate, err := manager.authority.certificateFor(host)
	if err != nil {
		manager.errors.Add(1)
		manager.logger.Printf("certificate unavailable device=%d host=%s error=%v", item.ID, host, err)
		manager.forwardRaw(incoming, buffered, payload, target, host)
		return
	}
	wrapped := tls.Server(&prefixConn{Conn: incoming, prefix: payload, Reader: buffered},
		&tls.Config{Certificates: []tls.Certificate{*certificate}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}})
	if err := wrapped.HandshakeContext(context.Background()); err != nil {
		manager.logger.Printf("selected handshake failed device=%d host=%s error=%v", item.ID, host, err)
		return
	}
	_ = wrapped.SetDeadline(time.Time{})
	transport := manager.transportFor(target, host)
	handler := manager.interceptor(item, host, target, transport)
	if wrapped.ConnectionState().NegotiatedProtocol == "h2" {
		h2 := &http2.Server{IdleTimeout: idleTimeout, ReadIdleTimeout: 30 * time.Second, PingTimeout: 15 * time.Second, MaxReadFrameSize: headerLimit}
		h2.ServeConn(wrapped, &http2.ServeConnOpts{Handler: handler})
		return
	}
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: requestTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    headerLimit,
	}
	manager.serveTracked(server, wrapped)
}

func (manager *proxyManager) handleHTTP(connection net.Conn, reader *bufio.Reader, target string, item device) {
	prefix, host, err := readHTTPHead(reader)
	if err != nil || host == "" || !domainMatches(item.Domains, host) {
		manager.forwardRaw(connection, reader, prefix, target, host)
		return
	}
	_ = connection.SetDeadline(time.Time{})
	transport := manager.transportFor(target, "")
	server := &http.Server{
		Handler:           manager.interceptor(item, "", target, transport),
		ReadHeaderTimeout: requestTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    headerLimit,
	}
	wrapped := &prefixConn{Conn: connection, prefix: prefix, Reader: reader}
	manager.serveTracked(server, wrapped)
}

func (manager *proxyManager) serveTracked(server *http.Server, connection net.Conn) {
	tracked := newTrackingConn(connection)
	listener := newOneConnectionListener(tracked)
	_ = server.Serve(listener)
	<-tracked.done
}

func (manager *proxyManager) forwardRaw(connection net.Conn, reader *bufio.Reader, prefix []byte, target string, fallbackHost ...string) {
	if target == "" && len(fallbackHost) > 0 && fallbackHost[0] != "" {
		target = net.JoinHostPort(fallbackHost[0], "443")
	}
	upstream, err := net.DialTimeout("tcp", target, upstreamTimeout)
	if err != nil {
		manager.errors.Add(1)
		manager.logger.Printf("passthrough dial failed error=%v", err)
		return
	}
	defer upstream.Close()
	if len(prefix) != 0 {
		if _, err = upstream.Write(prefix); err != nil {
			manager.errors.Add(1)
			return
		}
	}
	_ = connection.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})
	relayBuffered(connection, reader, upstream)
}

func (manager *proxyManager) interceptor(item device, tlsHost, target string, transport *http.Transport) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, incoming *http.Request) {
		host := tlsHost
		if host == "" {
			host = hostOnly(incoming.Host)
		}
		if tlsHost == "" && !domainMatches(item.Domains, host) {
			manager.passHTTP(writer, incoming, target, transport)
			return
		}
		manager.requests.Add(1)
		scheme := "https"
		if tlsHost == "" {
			scheme = "http"
		}
		requestSampler := newBodyRecorder(bodyLimit)
		if incoming.ContentLength > bodyStoreLimit {
			requestSampler.enabled = false
		}
		if incoming.Body != nil {
			incoming.Body = sampleBody(incoming.Body, requestSampler)
		}
		var once sync.Once
		record := func(status int, responseHeader http.Header, responseBody string) {
			once.Do(func() {
				event := newFlow(item.ID, host, incoming.Method, incoming.URL.RequestURI(), status,
					incoming.Header, responseHeader, requestSampler.String(), responseBody)
				event.Decrypted = tlsHost != ""
				manager.recordFlow(&event)
			})
		}
		if manager.engine.hasRewrite("http-request", item.ID, host) {
			manager.rewriteRequest(item, host, scheme, incoming)
		}
		proxy := &httputil.ReverseProxy{
			Transport: transport,
			ErrorLog:  manager.logger,
			Director: func(request *http.Request) {
				request.URL.Scheme = scheme
				request.URL.Host = host
				if tlsHost == "" {
					request.URL.Host = target
				}
				request.Host = incoming.Host
				request.RequestURI = ""
			},
			ModifyResponse: func(response *http.Response) error {
				if err := decodeHTTPBody(response); err != nil {
					manager.errors.Add(1)
					manager.logger.Printf("response decode failed device=%d error=%v", item.ID, err)
					return err
				}
				if manager.engine.hasRewrite("http-response", item.ID, host) {
					manager.rewriteResponse(item, host, incoming, response)
				}
				sample := response.ContentLength <= bodyStoreLimit
				recorder := newRecordingBody(response.Body, func(body string) {
					record(response.StatusCode, response.Header, body)
				}, sample)
				response.Body = recorder
				return nil
			},
			ErrorHandler: func(writer http.ResponseWriter, _ *http.Request, err error) {
				manager.errors.Add(1)
				manager.logger.Printf("upstream failed device=%d error=%v", item.ID, err)
				record(http.StatusBadGateway, http.Header{}, "")
				http.Error(writer, "Bad Gateway", http.StatusBadGateway)
			},
		}
		proxy.FlushInterval = -1
		proxy.ServeHTTP(writer, incoming)
	})
}

func (manager *proxyManager) passHTTP(writer http.ResponseWriter, incoming *http.Request, target string, transport *http.Transport) {
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		ErrorLog:  manager.logger,
		Director: func(request *http.Request) {
			request.URL.Scheme = "http"
			request.URL.Host = target
			request.RequestURI = ""
		},
	}
	proxy.ServeHTTP(writer, incoming)
}

func (manager *proxyManager) recordFlow(event *flow) {
	manager.scripts.Add(1)
	go func() {
		defer manager.scripts.Done()
		manager.storeFlow(event)
	}()
}

func (manager *proxyManager) storeFlow(event *flow) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := manager.engine.db.insertFlow(ctx, event); err != nil {
		manager.logger.Printf("flow store failed device=%d host=%s error=%v", event.DeviceID, event.Host, err)
		return
	}
	manager.inserts.Add(1)
	manager.scripts.Add(1)
	go func() {
		defer manager.scripts.Done()
		scriptContext, cancel := context.WithTimeout(context.Background(), scriptRunTimeout+time.Second)
		defer cancel()
		manager.engine.applyScripts(scriptContext, *event)
	}()
}

func originalDestination(connection net.Conn) (string, error) {
	raw, ok := connection.(syscall.Conn)
	if !ok {
		return "", errors.New("connection does not expose a descriptor")
	}
	control, err := raw.SyscallConn()
	if err != nil {
		return "", err
	}
	var target string
	var controlErr error
	if err = control.Control(func(descriptor uintptr) {
		target, controlErr = getOriginalDestination(descriptor)
	}); err != nil {
		return "", err
	}
	if controlErr != nil {
		return "", controlErr
	}
	return target, nil
}

type prefixConn struct {
	net.Conn
	prefix []byte
	io.Reader
}

func (connection *prefixConn) Read(data []byte) (int, error) {
	if len(connection.prefix) != 0 {
		count := copy(data, connection.prefix)
		connection.prefix = connection.prefix[count:]
		return count, nil
	}
	if connection.Reader != nil {
		return connection.Reader.Read(data)
	}
	return connection.Conn.Read(data)
}

type trackingConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func newTrackingConn(connection net.Conn) *trackingConn {
	return &trackingConn{Conn: connection, done: make(chan struct{})}
}

func (connection *trackingConn) Close() error {
	err := connection.Conn.Close()
	connection.once.Do(func() { close(connection.done) })
	return err
}

type oneConnectionListener struct {
	connection net.Conn
	mu         sync.Mutex
	delivered  bool
}

func newOneConnectionListener(connection net.Conn) net.Listener {
	return &oneConnectionListener{connection: connection}
}

func (listener *oneConnectionListener) Accept() (net.Conn, error) {
	listener.mu.Lock()
	defer listener.mu.Unlock()
	if !listener.delivered && listener.connection != nil {
		listener.delivered = true
		return listener.connection, nil
	}
	return nil, net.ErrClosed
}

func (listener *oneConnectionListener) Close() error { return nil }

func (listener *oneConnectionListener) Addr() net.Addr { return &net.TCPAddr{} }

func readHTTPHead(reader *bufio.Reader) ([]byte, string, error) {
	var head []byte
	for {
		line, err := reader.ReadSlice('\n')
		head = append(head, line...)
		if len(head) > headerLimit {
			return head, "", errors.New("HTTP header too large")
		}
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			return head, "", err
		}
		if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
			break
		}
	}
	lines := strings.Split(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n")
	if len(lines) < 2 || len(strings.Fields(lines[0])) < 2 {
		return head, "", errors.New("invalid HTTP request line")
	}
	host := ""
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		name, value, found := strings.Cut(line, ":")
		if found && strings.EqualFold(strings.TrimSpace(name), "host") {
			host = hostOnly(strings.TrimSpace(value))
			break
		}
	}
	return head, host, nil
}

func hostOnly(value string) string {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.Trim(value, "[]")
	return canonical(value)
}

type bodyReader struct {
	source   io.Reader
	recorder *bodyRecorder
}

func (reader *bodyReader) Read(data []byte) (int, error) {
	count, err := reader.source.Read(data)
	if count > 0 {
		reader.recorder.Write(data[:count])
	}
	return count, err
}

func readClientHello(reader *bufio.Reader) (string, []byte, error) {
	var payload []byte
	var handshake []byte
	for len(payload) < maxRecordSize {
		record := make([]byte, 5)
		if _, err := io.ReadFull(reader, record); err != nil {
			return "", payload, err
		}
		if record[0] != 22 {
			return "", append(payload, record...), nil
		}
		length := int(binary.BigEndian.Uint16(record[3:5]))
		if length <= 0 || length > (1<<14)+2048 {
			return "", payload, errors.New("invalid TLS record")
		}
		body := make([]byte, length)
		if _, err := io.ReadFull(reader, body); err != nil {
			return "", payload, err
		}
		payload = append(payload, append(record, body...)...)
		handshake = append(handshake, body...)
		host, complete, err := parseClientHelloMessage(handshake)
		if err != nil || complete {
			return host, payload, err
		}
	}
	return "", payload, errors.New("ClientHello too large")
}

func parseClientHelloMessage(handshake []byte) (string, bool, error) {
	if len(handshake) < 4 {
		return "", false, nil
	}
	if handshake[0] != 1 {
		return "", true, errors.New("expected TLS handshake")
	}
	length := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	body := handshake[4:]
	if len(body) < length {
		return "", false, nil
	}
	if length < 34 {
		return "", true, errors.New("short ClientHello")
	}
	offset := 34
	if offset >= length {
		return "", true, errors.New("invalid ClientHello")
	}
	offset += 1 + int(body[offset])
	if offset+2 > length {
		return "", true, errors.New("invalid ClientHello")
	}
	offset += 2 + int(binary.BigEndian.Uint16(body[offset:offset+2]))
	if offset+1 > length {
		return "", true, errors.New("invalid ClientHello")
	}
	offset += 1 + int(body[offset])
	if offset+2 > length {
		return "", true, errors.New("invalid ClientHello")
	}
	extensions := body[offset:]
	if len(extensions) < 2 {
		return "", true, nil
	}
	size := int(binary.BigEndian.Uint16(extensions[0:2]))
	extensions = extensions[2:]
	if size > len(extensions) || size == 0 {
		return "", true, errors.New("invalid TLS extensions")
	}
	extensions = extensions[:size]
	for len(extensions) >= 4 {
		kind := binary.BigEndian.Uint16(extensions)
		extLength := int(binary.BigEndian.Uint16(extensions[2:4]))
		extensions = extensions[4:]
		if extLength > len(extensions) {
			return "", true, errors.New("invalid TLS extension")
		}
		if kind == 0 && extLength >= 5 && extensions[2] == 0 {
			hostLength := int(binary.BigEndian.Uint16(extensions[3:5]))
			if hostLength <= 0 || 5+hostLength > extLength {
				return "", true, errors.New("invalid SNI")
			}
			host := canonical(string(extensions[5 : 5+hostLength]))
			return host, true, nil
		}
		extensions = extensions[extLength:]
	}
	return "", true, nil
}

func relayBuffered(client net.Conn, clientReader io.Reader, upstream net.Conn) {
	finished := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(client, upstream)
		if half, ok := client.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
		finished <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(upstream, clientReader)
		if half, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
		finished <- struct{}{}
	}()
	<-finished
	<-finished
}

// rewriteRequest runs http-request scripts synchronously (fail-open).
func (manager *proxyManager) rewriteRequest(item device, host, scheme string, incoming *http.Request) {
	var body []byte
	if incoming.Body != nil && incoming.ContentLength >= 0 && incoming.ContentLength <= bodyStoreLimit {
		var readErr error
		body, readErr = io.ReadAll(io.LimitReader(incoming.Body, bodyStoreLimit+1))
		if readErr != nil || int64(len(body)) > bodyStoreLimit {
			incoming.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), incoming.Body))
			return
		}
		incoming.Body.Close()
	}
	event := newFlow(item.ID, host, incoming.Method, incoming.URL.RequestURI(), 0,
		incoming.Header, http.Header{}, string(body), "")
	event.Decrypted = scheme == "https"
	done := manager.engine.rewriteScripts(incoming.Context(), "http-request", event)
	if done == nil {
		if body != nil {
			incoming.Body = io.NopCloser(bytes.NewReader(body))
			incoming.ContentLength = int64(len(body))
		}
		return
	}
	applyDoneToRequest(incoming, done, body)
}

func applyDoneToRequest(incoming *http.Request, done map[string]any, originalBody []byte) {
	if headers, ok := done["headers"].(map[string]any); ok {
		incoming.Header = http.Header{}
		for name, value := range headers {
			incoming.Header.Set(name, fmt.Sprint(value))
		}
	}
	body := originalBody
	if text, ok := done["body"].(string); ok {
		body = []byte(text)
	}
	if body != nil {
		incoming.Body = io.NopCloser(bytes.NewReader(body))
		incoming.ContentLength = int64(len(body))
		incoming.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}
	if rawURL, ok := done["url"].(string); ok && rawURL != "" {
		if parsed, err := url.Parse(rawURL); err == nil {
			if parsed.Path != "" {
				incoming.URL.Path = parsed.Path
			}
			incoming.URL.RawQuery = parsed.RawQuery
		}
	}
}

// rewriteResponse buffers up to 1 MiB, runs http-response scripts, fail-open.
func (manager *proxyManager) rewriteResponse(item device, host string, incoming *http.Request, response *http.Response) {
	if response.ContentLength > bodyStoreLimit {
		return
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, bodyStoreLimit+1))
	if err != nil || int64(len(body)) > bodyStoreLimit {
		// Never truncate: splice the buffered prefix back onto the stream.
		response.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), response.Body))
		return
	}
	response.Body.Close()
	event := newFlow(item.ID, host, incoming.Method, incoming.URL.RequestURI(), response.StatusCode,
		incoming.Header, response.Header, "", string(body))
	event.Decrypted = true
	done := manager.engine.rewriteScripts(incoming.Context(), "http-response", event)
	if done == nil {
		response.Body = io.NopCloser(bytes.NewReader(body))
		response.ContentLength = int64(len(body))
		return
	}
	if headers, ok := done["headers"].(map[string]any); ok {
		response.Header = http.Header{}
		for name, value := range headers {
			response.Header.Set(name, fmt.Sprint(value))
		}
	}
	if text, ok := done["body"].(string); ok {
		body = []byte(text)
	}
	if status, ok := doneStatus(done); ok && status >= 100 && status < 600 {
		response.StatusCode = status
		response.Status = fmt.Sprintf("%d %s", response.StatusCode, http.StatusText(response.StatusCode))
	}
	response.Header.Del("Content-Encoding")
	response.Header.Set("Content-Length", strconv.Itoa(len(body)))
	response.Body = io.NopCloser(bytes.NewReader(body))
	response.ContentLength = int64(len(body))
}
