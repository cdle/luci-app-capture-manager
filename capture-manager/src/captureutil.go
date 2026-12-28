package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

func newFlow(deviceID int64, host, method, path string, status int, request, response http.Header, requestBody, responseBody string) flow {
	return flow{DeviceID: deviceID, Host: canonical(host), CreatedAt: time.Now().UnixMilli(), Method: method,
		Path: path, Status: status, RequestHeaders: headerMap(request), ResponseHeaders: headerMap(response),
		RequestBody: truncateText(requestBody, bodyLimit), ResponseBody: truncateText(responseBody, bodyLimit)}
}

func (item flow) URL() string {
	scheme := "http"
	if item.Decrypted {
		scheme = "https"
	}
	return scheme + "://" + item.Host + item.Path
}

func truncateText(value string, maximum int) string {
	if len(value) > maximum {
		return value[:maximum]
	}
	return value
}

func headerMap(header http.Header) map[string]string {
	result := map[string]string{}
	for name, values := range header {
		key := strings.ToLower(name)
		result[key] = strings.Join(values, ", ")
	}
	return result
}

func decodeHTTPBody(response *http.Response) error {
	switch strings.ToLower(response.Header.Get("Content-Encoding")) {
	case "", "identity":
		return nil
	case "gzip":
		reader, err := gzip.NewReader(response.Body)
		if err != nil {
			response.Body.Close()
			return err
		}
		response.Body = &onCloseReader{Reader: reader, underlying: response.Body}
	case "deflate":
		response.Body = &onCloseReader{Reader: flate.NewReader(response.Body), underlying: response.Body}
	case "br":
		response.Body = &onCloseReader{Reader: brotli.NewReader(response.Body), underlying: response.Body}
	case "zstd":
		reader, err := zstd.NewReader(response.Body)
		if err != nil {
			response.Body.Close()
			return err
		}
		response.Body = &onCloseReader{Reader: reader.IOReadCloser(), underlying: response.Body}
	default:
		return nil
	}
	response.Header.Del("Content-Encoding")
	response.Header.Del("Content-Length")
	response.ContentLength = -1
	return nil
}

type onCloseReader struct {
	io.Reader
	underlying io.Closer
}

func (reader *onCloseReader) Close() error {
	if closer, ok := reader.Reader.(io.Closer); ok {
		_ = closer.Close()
	}
	return reader.underlying.Close()
}

type bodyRecorder struct {
	buffer  bytes.Buffer
	limit   int
	total   int
	enabled bool
	dropped bool
}

func newBodyRecorder(limit int) *bodyRecorder {
	return &bodyRecorder{limit: limit, enabled: true}
}

func (recorder *bodyRecorder) Write(data []byte) (int, error) {
	if !recorder.enabled || recorder.dropped {
		return len(data), nil
	}
	recorder.total += len(data)
	if recorder.total > bodyStoreLimit {
		recorder.buffer.Reset()
		recorder.dropped = true
		return len(data), nil
	}
	if recorder.buffer.Len() < recorder.limit {
		remaining := recorder.limit - recorder.buffer.Len()
		if len(data) < remaining {
			remaining = len(data)
		}
		recorder.buffer.Write(data[:remaining])
	}
	return len(data), nil
}

func (recorder *bodyRecorder) String() string {
	if recorder.dropped {
		return ""
	}
	return recorder.buffer.String()
}

func sampleBody(source io.ReadCloser, recorder *bodyRecorder) io.ReadCloser {
	return struct {
		io.Reader
		io.Closer
	}{io.TeeReader(source, recorder), source}
}

type recordingBody struct {
	io.ReadCloser
	reader  *bodyRecorder
	onClose func(string)
	once    sync.Once
}

func newRecordingBody(source io.ReadCloser, onClose func(string), sample bool) io.ReadCloser {
	reader := newBodyRecorder(bodyLimit)
	reader.enabled = sample
	return &recordingBody{ReadCloser: sampleBody(source, reader), reader: reader, onClose: onClose}
}

func (body *recordingBody) Close() error {
	err := body.ReadCloser.Close()
	body.once.Do(func() {
		if body.onClose != nil {
			body.onClose(body.reader.String())
		}
	})
	return err
}

func getOriginalDestination(descriptor uintptr) (string, error) {
	// SO_ORIGINAL_DST (80) at SOL_IP for IPv4, IP6T_SO_ORIGINAL_DST (80)
	// at IPPROTO_IPV6 (41) for IPv6. Try IPv6 first when the socket is v6:
	// the v4 call on a v6 socket returns an error, and vice versa.
	var size uint32 = 40
	response := make([]byte, size)
	if errno := getsockopt(int(descriptor), 41, 80, &response[0], &size); errno == 0 && size >= 28 && response[0] == 10 && response[1] == 0 {
		port := int(response[2])<<8 | int(response[3])
		address := net.IP(response[8:24]).String()
		return net.JoinHostPort(address, fmt.Sprint(port)), nil
	}
	size = 40
	if errno := getsockopt(int(descriptor), 0, 80, &response[0], &size); errno != 0 {
		return "", errno
	}
	port := int(response[2])<<8 | int(response[3])
	address := net.IP(response[4:8]).String()
	return net.JoinHostPort(address, fmt.Sprint(port)), nil
}

func getsockopt(descriptor, level, option int, value *byte, size *uint32) syscall.Errno {
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(descriptor), uintptr(level),
		uintptr(option), uintptr(unsafe.Pointer(value)), uintptr(unsafe.Pointer(size)), 0)
	return errno
}
