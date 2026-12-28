package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

type daemonConfig struct {
	BuildID  string `json:"build_id"`
	SockName string `json:"sock_name"`
	UID      int    `json:"uid"`
	GID      int    `json:"gid"`
	Policy   string `json:"policy"`
	DNS      string `json:"dns"`
	Target   string `json:"target,omitempty"`
}

func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyTok.(string)
				folded := strings.ToLower(key)
				if !ok || seen[folded] {
					return errors.New("clave JSON duplicada")
				}
				seen[folded] = true
				if err = walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		case '[':
			for dec.More() {
				if err = walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
		return nil
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("bytes JSON sobrantes")
	}
	return nil
}

func readConfigLine(r *bufio.Reader) (daemonConfig, error) {
	line, err := r.ReadSlice('\n')
	if err != nil {
		return daemonConfig{}, errors.New("configuración inicial ausente o truncada")
	}
	if len(line) > 128*1024 {
		return daemonConfig{}, errors.New("configuración inicial demasiado grande")
	}
	raw := bytes.TrimSuffix(line, []byte{'\n'})
	if len(raw) == 0 || bytes.Contains(raw, []byte{'\r'}) {
		return daemonConfig{}, errors.New("configuración inicial inválida")
	}
	if err = rejectDuplicateJSONKeys(raw); err != nil {
		return daemonConfig{}, err
	}
	var cfg daemonConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&cfg); err != nil {
		return cfg, err
	}
	if dec.Decode(new(any)) != io.EOF {
		return cfg, errors.New("bytes JSON sobrantes")
	}
	if cfg.BuildID != buildID {
		return cfg, errors.New("build_id incompatible")
	}
	return cfg, nil
}

func resolveTarget(host string, policy Policy, dns string, pins *dnsPins, locals []netip.Prefix) (netip.Addr, error) {
	if addr, ok := canonicalIPv4(host); ok {
		if PolicyAllows(addr, policy, locals) {
			return addr, nil
		}
		return netip.Addr{}, errors.New("destino rechazado por policy")
	}
	if !validHostname(host) {
		return netip.Addr{}, errors.New("hostname inválido")
	}
	if addr, ok := policy.Pairs[host]; ok {
		if PolicyAllows(addr, policy, locals) {
			return addr, nil
		}
		return netip.Addr{}, errors.New("destino rechazado por policy")
	}
	if dns == "" {
		return netip.Addr{}, errors.New("nombre sin par aprobado ni --dns")
	}
	if addr, ok := pins.get(host); ok {
		if PolicyAllows(addr, policy, locals) {
			return addr, nil
		}
		return netip.Addr{}, errors.New("pin DNS rechazado por policy o namespace")
	}
	dnsAddr, ok := canonicalIPv4(dns)
	if !ok {
		return netip.Addr{}, errors.New("resolvedor DNS inválido")
	}
	answers, err := QueryDNSA(host, dnsAddr)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, addr := range answers {
		if PolicyAllows(addr, policy, locals) {
			return pins.pin(host, addr)
		}
	}
	return netip.Addr{}, errors.New("DNS sin IPv4 permitida")
}

func socksReply(code byte) []byte { return []byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0} }
func readFullDeadline(conn net.Conn, b []byte) error {
	_ = conn.SetReadDeadline(time.Now().Add(HANDSHAKE_TIMEOUT))
	_, err := io.ReadFull(conn, b)
	return err
}

func dialTCP4(addr netip.Addr, port int) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), CONNECT_TIMEOUT)
	defer cancel()
	d := net.Dialer{}
	return d.DialTCP(ctx, "tcp4", netip.AddrPort{}, netip.AddrPortFrom(addr, uint16(port)))
}

type targetDialer func(netip.Addr, int) (net.Conn, error)
type localsReader func() ([]netip.Prefix, error)

func handleDaemonConn(conn net.Conn, policy Policy, dns string, pins *dnsPins) {
	handleDaemonConnWith(conn, policy, dns, pins, ReadLocalIPv4s, dialTCP4, HALF_CLOSE_GRACE)
}

func handleDaemonConnWith(conn net.Conn, policy Policy, dns string, pins *dnsPins, readLocals localsReader, dial targetDialer, grace time.Duration) {
	defer func() { _ = recover(); conn.Close() }()
	var head [2]byte
	if readFullDeadline(conn, head[:]) != nil || head[0] != 5 || head[1] < 1 {
		return
	}
	methods := make([]byte, int(head[1]))
	if readFullDeadline(conn, methods) != nil {
		return
	}
	noauth := false
	for _, m := range methods {
		if m == 0 {
			noauth = true
		}
	}
	if !noauth {
		_, _ = conn.Write([]byte{5, 255})
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}
	var req [4]byte
	if readFullDeadline(conn, req[:]) != nil {
		return
	}
	if req[0] != 5 || req[2] != 0 {
		_, _ = conn.Write(socksReply(1))
		return
	}
	if req[1] != 1 {
		_, _ = conn.Write(socksReply(7))
		return
	}
	host := ""
	switch req[3] {
	case 1:
		var b [4]byte
		if readFullDeadline(conn, b[:]) != nil {
			return
		}
		host = netip.AddrFrom4(b).String()
	case 3:
		var n [1]byte
		if readFullDeadline(conn, n[:]) != nil || n[0] < 1 {
			return
		}
		b := make([]byte, int(n[0]))
		if readFullDeadline(conn, b) != nil {
			return
		}
		host = string(b)
	case 4:
		var discard [18]byte
		_ = readFullDeadline(conn, discard[:])
		_, _ = conn.Write(socksReply(8))
		return
	default:
		_, _ = conn.Write(socksReply(8))
		return
	}
	var pb [2]byte
	if readFullDeadline(conn, pb[:]) != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb[:]))
	locals, err := readLocals()
	if err != nil {
		_, _ = conn.Write(socksReply(2))
		return
	}
	addr, err := resolveTarget(host, policy, dns, pins, locals)
	if err != nil || port < 1 {
		code := byte(2)
		if _, ok := canonicalIPv4(host); !ok {
			code = 4
		}
		_, _ = conn.Write(socksReply(code))
		return
	}
	up, err := dial(addr, port)
	if err != nil {
		_, _ = conn.Write(socksReply(5))
		return
	}
	defer up.Close()
	if _, err = conn.Write(socksReply(0)); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	spliceGrace(conn, up, grace)
}

func splice(a, b net.Conn) {
	spliceGrace(a, b, HALF_CLOSE_GRACE)
}

func spliceGrace(a, b net.Conn, grace time.Duration) {
	var wg sync.WaitGroup
	wg.Add(2)
	first := make(chan struct{}, 2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		}
		first <- struct{}{}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	<-first
	both := make(chan struct{})
	go func() { wg.Wait(); close(both) }()
	select {
	case <-both:
	case <-time.After(grace):
		_ = a.Close()
		_ = b.Close()
		<-both
	}
}

func runDaemon() error {
	syscall.Umask(0177)
	reader := bufio.NewReaderSize(os.Stdin, 128*1024+1)
	cfg, err := readConfigLine(reader)
	if err != nil {
		return err
	}
	if err = validateSockName(cfg.SockName); err != nil {
		return err
	}
	policy, err := DecodePolicy(cfg.Policy)
	if err != nil {
		return err
	}
	locals, err := ReadLocalIPv4s()
	if err != nil {
		return err
	}
	if cfg.DNS != "" {
		addr, ok := canonicalIPv4(cfg.DNS)
		if !ok || !PolicyAllows(addr, policy, locals) {
			return errors.New("resolvedor DNS rechazado por policy o namespace")
		}
	}
	ln, dfd, err := createUnixListener(cfg.SockName, cfg.UID, cfg.GID)
	if err != nil {
		return err
	}
	defer func() { ln.Close(); _ = unlinkat(dfd, cfg.SockName); syscall.Close(dfd) }()
	fmt.Println("READY")
	pins := newDNSPins()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(stop)
	eof := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, reader); close(eof) }()
	sem := make(chan struct{}, MAX_CONNECTIONS)
	acceptErr := make(chan error, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				acceptErr <- err
				return
			}
			select {
			case sem <- struct{}{}:
				go func() { defer func() { _ = recover(); <-sem }(); handleDaemonConn(conn, policy, cfg.DNS, pins) }()
			default:
				conn.Close()
			}
		}
	}()
	select {
	case <-stop:
	case <-eof:
	case err = <-acceptErr:
	}
	return err
}

func runResolveA() error {
	reader := bufio.NewReaderSize(os.Stdin, 128*1024+1)
	cfg, err := readConfigLine(reader)
	if err != nil {
		return err
	}
	policy, err := DecodePolicy(cfg.Policy)
	if err != nil {
		return err
	}
	locals, err := ReadLocalIPv4s()
	if err != nil {
		return err
	}
	addr, err := resolveTarget(cfg.Target, policy, cfg.DNS, newDNSPins(), locals)
	if err != nil {
		return err
	}
	fmt.Println(addr.String())
	return nil
}

var _ = strings.Builder{}
