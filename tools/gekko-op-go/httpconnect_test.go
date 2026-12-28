package main

import (
	"net"
	"testing"
)

func TestHTTPConnectParser(t *testing.T) {
	good := []string{"CONNECT app.test:443 HTTP/1.1\r\nHost: app.test:443\r\nProxy-Authorization: Basic secret\r\nContent-Length: 0\r\n\r\n", "CONNECT 192.0.2.10:80 HTTP/1.0\r\n\r\n"}
	for _, raw := range good {
		if _, err := parseHTTPConnect([]byte(raw)); err != nil {
			t.Fatalf("rejected %q: %v", raw, err)
		}
	}
	bad := []string{"GET http://app.test/ HTTP/1.1\r\n\r\n", "CONNECT app.test:+443 HTTP/1.1\r\n\r\n", "CONNECT app.test:0443 HTTP/1.1\r\n\r\n", "CONNECT APP.test:443 HTTP/1.1\r\n\r\n", "CONNECT app.test:443 HTTP/1.1\n\n", "CONNECT app.test:443 HTTP/1.1\r\n Host: app.test:443\r\n\r\n", "CONNECT app.test:443 HTTP/1.1\r\nHost: app.test:443\r\nHost: app.test:443\r\n\r\n", "CONNECT app.test:443 HTTP/1.1\r\nContent-Length: 1\r\n\r\nX", "CONNECT app.test:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", "CONNECT app.test:443 HTTP/1.1\r\nHost: other.test:443\r\n\r\n", "CONNECT app.test:443 HTTP/1.1\r\nX: a\x00b\r\n\r\n"}
	for _, raw := range bad {
		if _, err := parseHTTPConnect([]byte(raw)); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}

func TestHTTPResponsesAreConstant(t *testing.T) {
	if httpConnected != "HTTP/1.1 200 Connection Established\r\n\r\n" || len(httpBad) == 0 || len(httpDenied) == 0 {
		t.Fatal("response constants changed")
	}
}

func TestReadHTTPHeaderRejectsQueuedBody(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() { _, _ = client.Write([]byte("CONNECT x.example:443 HTTP/1.1\r\nHost: x.example:443\r\n\r\nX")) }()
	if _, err := readHTTPHeader(server); err == nil {
		t.Fatal("aceptó bytes extra tras las cabeceras")
	}
}
