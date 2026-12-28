package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const httpConnected = "HTTP/1.1 200 Connection Established\r\n\r\n"
const httpBad = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
const httpMethodNotAllowed = "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
const httpForbidden = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
const httpDenied = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"

var errMethodNotAllowed = errors.New("sólo CONNECT está permitido")
var errPolicyDenied = errors.New("destino rechazado por policy")

type connectRequest struct {
	authority, host string
	port            int
}

func parseHTTPConnect(raw []byte) (connectRequest, error) {
	if len(raw) > 8192 || len(raw) < 4 || strings.IndexByte(string(raw), 0) >= 0 {
		return connectRequest{}, errors.New("cabecera HTTP inválida")
	}
	if !strings.HasSuffix(string(raw), "\r\n\r\n") {
		return connectRequest{}, errors.New("cabecera HTTP incompleta")
	}
	for i, b := range raw {
		if b == '\r' && (i+1 >= len(raw) || raw[i+1] != '\n') {
			return connectRequest{}, errors.New("CR suelto")
		}
		if b == '\n' && (i == 0 || raw[i-1] != '\r') {
			return connectRequest{}, errors.New("LF suelto")
		}
	}
	lines := strings.Split(string(raw[:len(raw)-4]), "\r\n")
	if len(lines) < 1 {
		return connectRequest{}, errors.New("request line ausente")
	}
	parts := strings.Split(lines[0], " ")
	if len(parts) != 3 || (parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0") {
		return connectRequest{}, errors.New("request line inválida")
	}
	if parts[0] != "CONNECT" {
		for _, c := range parts[0] {
			if c < 'A' || c > 'Z' {
				return connectRequest{}, errors.New("método HTTP inválido")
			}
		}
		return connectRequest{}, errMethodNotAllowed
	}
	authority := parts[1]
	if strings.Count(authority, ":") != 1 {
		return connectRequest{}, errors.New("authority inválida")
	}
	hp := strings.SplitN(authority, ":", 2)
	host, pt := hp[0], hp[1]
	if host == "" || pt == "" || (len(pt) > 1 && pt[0] == '0') {
		return connectRequest{}, errors.New("authority inválida")
	}
	port, err := parseDecimalPort(pt)
	if err != nil {
		return connectRequest{}, errors.New("puerto inválido")
	}
	if _, ok := canonicalIPv4(host); !ok && !validHostname(host) {
		return connectRequest{}, errors.New("host inválido")
	}
	seen := map[string]bool{}
	for _, line := range lines[1:] {
		if line == "" || line[0] == ' ' || line[0] == '\t' {
			return connectRequest{}, errors.New("obs-fold o cabecera vacía")
		}
		at := strings.IndexByte(line, ':')
		if at < 1 {
			return connectRequest{}, errors.New("cabecera inválida")
		}
		name := strings.ToLower(line[:at])
		for _, c := range name {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", c)) {
				return connectRequest{}, errors.New("nombre de cabecera inválido")
			}
		}
		value := strings.TrimSpace(line[at+1:])
		if name == "host" || name == "content-length" || name == "transfer-encoding" {
			if seen[name] {
				return connectRequest{}, errors.New("cabecera duplicada")
			}
			seen[name] = true
		}
		switch name {
		case "host":
			if value != authority {
				return connectRequest{}, errors.New("Host no coincide")
			}
		case "content-length":
			if value != "0" {
				return connectRequest{}, errors.New("Content-Length no cero")
			}
		case "transfer-encoding":
			return connectRequest{}, errors.New("Transfer-Encoding prohibido")
		case "proxy-authorization":
		}
	}
	return connectRequest{authority: authority, host: host, port: port}, nil
}

func readHTTPHeader(conn net.Conn) ([]byte, error) {
	_ = conn.SetDeadline(time.Now().Add(HANDSHAKE_TIMEOUT))
	buf := make([]byte, 0, 1024)
	chunk := make([]byte, 1024)
	for len(buf) <= 8192 {
		n, err := conn.Read(chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			if end := strings.Index(string(buf), "\r\n\r\n"); end >= 0 {
				if end+4 != len(buf) {
					return nil, errors.New("bytes extra tras cabeceras")
				}
				return buf, nil
			}
		}
		if err != nil {
			return nil, err
		}
	}
	return nil, errors.New("cabecera HTTP excede 8192 bytes")
}

func socksConnect(conn net.Conn, host string, port int) error {
	_ = conn.SetDeadline(time.Now().Add(HANDSHAKE_TIMEOUT))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil || greet != [2]byte{5, 0} {
		return errors.New("demonio rechazó NO AUTH")
	}
	req := []byte{5, 1, 0}
	if addr, ok := canonicalIPv4(host); ok {
		req = append(req, 1)
		a := addr.As4()
		req = append(req, a[:]...)
	} else {
		if len(host) > 253 {
			return errors.New("hostname largo")
		}
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	if _, err := conn.Write(req); err != nil {
		return err
	}
	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		return err
	}
	if rep[0] != 5 || rep[1] != 0 {
		if rep[0] == 5 && (rep[1] == 2 || rep[1] == 4) {
			return errPolicyDenied
		}
		return fmt.Errorf("SOCKS %02x", rep[1])
	}
	_ = conn.SetDeadline(time.Time{})
	return nil
}

func handleHTTPConn(client net.Conn, serverPort, dirfd int, sockName string, uid int) {
	defer func() { _ = recover(); client.Close() }()
	if !IsSameUserPeer(client, serverPort) {
		return
	}
	raw, err := readHTTPHeader(client)
	if err != nil {
		_, _ = io.WriteString(client, httpBad)
		return
	}
	req, err := parseHTTPConnect(raw)
	if err != nil {
		if errors.Is(err, errMethodNotAllowed) {
			_, _ = io.WriteString(client, httpMethodNotAllowed)
		} else {
			_, _ = io.WriteString(client, httpBad)
		}
		return
	}
	ctx, cancel := contextTimeout()
	defer cancel()
	up, err := dialUnixSafe(ctx, dirfd, sockName, uid)
	if err != nil {
		_, _ = io.WriteString(client, httpDenied)
		return
	}
	defer up.Close()
	if err = socksConnect(up, req.host, req.port); err != nil {
		if errors.Is(err, errPolicyDenied) {
			_, _ = io.WriteString(client, httpForbidden)
		} else {
			_, _ = io.WriteString(client, httpDenied)
		}
		return
	}
	if _, err = io.WriteString(client, httpConnected); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})
	splice(client, up)
}

func contextTimeout() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), CONNECT_TIMEOUT)
}
