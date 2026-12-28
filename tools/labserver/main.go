package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type upstreamReply struct {
	Upstream bool   `json:"upstream"`
	Scheme   string `json:"scheme"`
	Host     string `json:"host"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	Body     string `json:"body"`
}

type reportEntry struct {
	Time   string            `json:"time"`
	Method string            `json:"method"`
	Path   string            `json:"path"`
	Header map[string]string `json:"headers"`
	Body   string            `json:"body"`
}

func upstreamHandler(scheme string) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(request.Body, 1<<20))
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("X-Upstream", "yes")
		_ = json.NewEncoder(writer).Encode(upstreamReply{
			Upstream: true, Scheme: scheme, Host: request.Host, Method: request.Method, Path: request.URL.RequestURI(), Body: string(body),
		})
	})
}

func reportHandler(out string, mu *sync.Mutex) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(request.Body, 64<<10))
		headers := map[string]string{}
		for name := range request.Header {
			headers[name] = request.Header.Get(name)
		}
		entry := reportEntry{Time: time.Now().UTC().Format(time.RFC3339Nano), Method: request.Method,
			Path: request.URL.Path, Header: headers, Body: string(body)}
		line, _ := json.Marshal(entry)
		mu.Lock()
		file, err := os.OpenFile(out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err == nil {
			_, _ = file.Write(append(line, '\n'))
			_ = file.Close()
		}
		mu.Unlock()
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"ok":true}`)
	})
}

func main() {
	httpAddress := flag.String("http", "", "plain HTTP listen address")
	httpsAddress := flag.String("https", "", "HTTPS listen address")
	certPath := flag.String("cert", "", "TLS certificate")
	keyPath := flag.String("key", "", "TLS private key")
	reportAddress := flag.String("report", "", "report collector listen address")
	reportOut := flag.String("report-out", "/tmp/reports.jsonl", "report output file")
	flag.Parse()

	var servers []*http.Server
	var wait sync.WaitGroup
	if *httpAddress != "" {
		server := &http.Server{Addr: *httpAddress, Handler: upstreamHandler("http"), ReadHeaderTimeout: 5 * time.Second}
		servers = append(servers, server)
		wait.Add(1)
		go func() { defer wait.Done(); _ = server.ListenAndServe() }()
	}
	if *httpsAddress != "" {
		certificate, err := tls.LoadX509KeyPair(*certPath, *keyPath)
		if err != nil {
			log.Fatal(err)
		}
		server := &http.Server{Addr: *httpsAddress, Handler: upstreamHandler("https"), ReadHeaderTimeout: 5 * time.Second,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}}
		servers = append(servers, server)
		wait.Add(1)
		go func() {
			defer wait.Done()
			_ = server.ListenAndServeTLS("", "")
		}()
	}
	if *reportAddress != "" {
		var mu sync.Mutex
		server := &http.Server{Addr: *reportAddress, Handler: reportHandler(*reportOut, &mu), ReadHeaderTimeout: 5 * time.Second}
		servers = append(servers, server)
		wait.Add(1)
		go func() { defer wait.Done(); _ = server.ListenAndServe() }()
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	<-signals
	for _, server := range servers {
		_ = server.Close()
	}
	wait.Wait()
}
