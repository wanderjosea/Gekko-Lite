package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

type selfCase struct {
	id, desc string
	ok       bool
}

func testPolicyToken() string {
	raw, _ := json.Marshal(map[string]any{"version": 1, "egress": "scope", "entries": []string{"10.42.0.0/16"}, "pairs": [][]string{{"10.42.1.5", "app.test"}}})
	return base64.RawURLEncoding.EncodeToString(raw)
}
func rawPolicyToken(raw string) string { return base64.RawURLEncoding.EncodeToString([]byte(raw)) }

func selfTCPPair() (*net.TCPConn, *net.TCPConn, error) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, nil, err
	}
	accepted := make(chan *net.TCPConn, 1)
	go func() { c, _ := ln.AcceptTCP(); accepted <- c }()
	client, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	server := <-accepted
	_ = ln.Close()
	return client, server, nil
}

func selfSplice(inactive bool) bool {
	a, sa, err := selfTCPPair()
	if err != nil {
		return false
	}
	b, sb, err := selfTCPPair()
	if err != nil {
		a.Close()
		sa.Close()
		return false
	}
	defer a.Close()
	defer b.Close()
	done := make(chan struct{})
	go func() { spliceGrace(sa, sb, 30*time.Millisecond); close(done) }()
	if inactive {
		time.Sleep(90 * time.Millisecond)
		_ = a.SetDeadline(time.Now().Add(time.Second))
		_ = b.SetDeadline(time.Now().Add(time.Second))
		_, werr := a.Write([]byte("x"))
		one := make([]byte, 1)
		_, rerr := io.ReadFull(b, one)
		a.Close()
		b.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			return false
		}
		return werr == nil && rerr == nil && one[0] == 'x'
	}
	_ = a.CloseWrite()
	select {
	case <-done:
		return true
	case <-time.After(250 * time.Millisecond):
		return false
	}
}

func selfSOCKSCode(command, atyp byte, address []byte, port uint16, policy Policy, read localsReader, dial targetDialer) (byte, error) {
	server, client := net.Pipe()
	defer client.Close()
	go handleDaemonConnWith(server, policy, "", newDNSPins(), read, dial, 10*time.Millisecond)
	_ = client.SetDeadline(time.Now().Add(time.Second))
	_, _ = client.Write([]byte{5, 1, 0})
	var greet [2]byte
	if _, err := io.ReadFull(client, greet[:]); err != nil {
		return 0, err
	}
	req := []byte{5, command, 0, atyp}
	if command == 1 {
		req = append(req, address...)
		var pb [2]byte
		binary.BigEndian.PutUint16(pb[:], port)
		req = append(req, pb[:]...)
	}
	_, _ = client.Write(req)
	var reply [10]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil {
		return 0, err
	}
	return reply[1], nil
}

func runSelftest(w io.Writer) error {
	token := testPolicyToken()
	policy, err := DecodePolicy(token)
	if err != nil {
		return err
	}
	readOK := func() ([]netip.Prefix, error) { return nil, nil }
	noDial := func(netip.Addr, int) (net.Conn, error) { return nil, errors.New("dial") }

	loop, loopPort, loopErr := listenLoopback(0)
	loopOK := loopErr == nil && loopPort > 0 && loop.Addr().(*net.TCPAddr).IP.String() == "127.0.0.1"
	if loop != nil {
		loop.Close()
	}
	table := "0: 0100007F:C350 0100007F:0438 06 0 0 0 1000 0\n1: 0100007F:C351 0100007F:0438 01 0 0 0 1000 0\n"
	_, tw := lookupUID(table, "0100007F:C350", "0100007F:0438")
	uid, est := lookupUID(table, "0100007F:C351", "0100007F:0438")
	v6 := fmt.Sprintf("1: %s %s 01 0 0 0 %d 0\n", tcp6V4MappedAddress("127.0.0.1", 54321), tcp6V4MappedAddress("127.0.0.1", 1080), os.Getuid())
	v6uid, v6ok := peerUID(v6, "127.0.0.1", 54321, 1080, true)

	temp, err := os.MkdirTemp("", "gekko-op-selftest-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	_ = os.Chmod(temp, 0700)
	sockPath := filepath.Join(temp, "ok.sock")
	unixLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return err
	}
	unixLn.SetUnlinkOnClose(false)
	_ = os.Chmod(sockPath, 0600)
	dirfd, dirErr := openSockDir(temp, os.Getuid())
	safeFD, safeErr := openVerifiedSocketFD(dirfd, "ok.sock", os.Getuid())
	if safeFD >= 0 {
		syscall.Close(safeFD)
	}
	_ = os.Symlink(sockPath, filepath.Join(temp, "link.sock"))
	_, linkErr := openVerifiedSocketFD(dirfd, "link.sock", os.Getuid())
	_ = os.WriteFile(filepath.Join(temp, "regular.sock"), nil, 0600)
	_, regularErr := openVerifiedSocketFD(dirfd, "regular.sock", os.Getuid())
	_ = os.Chmod(sockPath, 0660)
	_, looseSockErr := openVerifiedSocketFD(dirfd, "ok.sock", os.Getuid())
	_ = os.Chmod(sockPath, 0600)
	alias := temp + "-link"
	_ = os.Symlink(temp, alias)
	_, dirLinkErr := openSockDir(alias, os.Getuid())
	_ = os.Remove(alias)
	chmod755 := syscall.Fchmod(dirfd, 0755)
	mode755 := verifySockDirFD(dirfd, os.Getuid())
	chmod1700 := syscall.Fchmod(dirfd, 01700)
	mode1700 := verifySockDirFD(dirfd, os.Getuid())
	_ = syscall.Fchmod(dirfd, 0700)

	_, mixedErr := DecodePolicy(rawPolicyToken(`{"version":1,"egress":"scope","entries":[],"Entries":[],"pairs":[]}`))
	_, trailingErr := DecodePolicy(rawPolicyToken(`{"version":1,"egress":"scope","entries":[],"pairs":[]} {}`))
	internet, _ := DecodePolicy(rawPolicyToken(`{"version":1,"egress":"internet","entries":[],"pairs":[]}`))
	fib := "Local:\n +-- 10.88.0.0/24\n |-- 10.88.0.1\n /24 host LOCAL\n |-- 10.88.0.2\n /32 host LOCAL\n"
	nets := ParseLocalIPv4s(fib)
	choice, choiceErr := CheckDNSChoice(token, "10.42.1.53")
	_, nonCanonical := canonicalIPv4("010.0.0.1")

	query, _ := buildDNSQuery("app.test", 7)
	packet := make([]byte, 12)
	binary.BigEndian.PutUint16(packet, 7)
	binary.BigEndian.PutUint16(packet[2:], 0x8180)
	binary.BigEndian.PutUint16(packet[4:], 1)
	binary.BigEndian.PutUint16(packet[6:], 1)
	packet = append(packet, query[12:]...)
	packet = append(packet, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 10, 42, 1, 5)
	answers, dnsErr := parseDNSResponse(packet, "app.test", 7)
	_, truncErr := parseDNSResponse(packet[:11], "app.test", 7)
	cycle := []byte{0, 7, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1}
	_, cycleErr := parseDNSResponse(cycle, "app.test", 7)
	_, noDNSErr := resolveTarget("other.test", policy, "", newDNSPins(), nil)
	fullPins := newDNSPins()
	for i := 0; i < MAX_DNS_CACHE; i++ {
		_, _ = fullPins.pin(fmt.Sprintf("h%d.test", i), netip.MustParseAddr("10.42.1.5"))
	}
	_, fullErr := fullPins.pin("overflow.test", netip.MustParseAddr("10.42.1.6"))
	pins := newDNSPins()
	first, _ := pins.pin("race.test", netip.MustParseAddr("10.42.1.5"))
	second, _ := pins.pin("race.test", netip.MustParseAddr("10.42.1.6"))
	_, pinErr := resolveTarget("race.test", policy, "10.42.1.53", pins, []netip.Prefix{netip.MustParsePrefix("10.42.1.5/32")})
	bindCode, _ := selfSOCKSCode(2, 1, []byte{10, 42, 1, 5}, 80, policy, readOK, noDial)
	udpCode, _ := selfSOCKSCode(3, 1, []byte{10, 42, 1, 5}, 80, policy, readOK, noDial)
	v6Code, _ := selfSOCKSCode(1, 4, make([]byte, 16), 80, policy, readOK, noDial)
	zeroCode, _ := selfSOCKSCode(1, 1, []byte{10, 42, 1, 5}, 0, policy, readOK, noDial)
	localCode, _ := selfSOCKSCode(1, 1, []byte{10, 42, 1, 5}, 80, policy, func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("10.42.1.5/32")}, nil }, noDial)
	fibCode, _ := selfSOCKSCode(1, 1, []byte{10, 42, 1, 5}, 80, policy, func() ([]netip.Prefix, error) { return nil, errors.New("fib") }, noDial)
	_, panicErr := selfSOCKSCode(1, 1, []byte{10, 42, 1, 5}, 80, policy, readOK, func(netip.Addr, int) (net.Conn, error) { panic("dial") })

	validForward, fwdOK := ParseForwardSpecs([]string{"1445:app.test:445", "8080:10.42.1.5:80"})
	_, privileged := ParseForwardSpecs([]string{"80:app.test:80"})
	_, duplicate := ParseForwardSpecs([]string{"1445:app.test:445", "1445:10.42.1.5:80"})
	_, implicitPriv := ParseForwardSpecs([]string{"app.test:80"})
	_, hostileFwd := ParseForwardSpecs([]string{"1445:APP.test:445"})

	argv := browserArgv("/usr/bin/chromium", "/p", "/d", 1080, "https://app.test/")
	prefs := browserPreferences("/safe/downloads")["download"].(map[string]any)
	browserDir := filepath.Join(temp, "browser")
	_ = os.Mkdir(browserDir, 0700)
	brave := filepath.Join(browserDir, "brave-browser")
	snap := filepath.Join(browserDir, "chromium")
	_ = os.WriteFile(brave, []byte("#!/bin/sh\nexit 0\n"), 0700)
	_ = os.WriteFile(snap, []byte("#!/bin/sh\nexec snap run chromium\n"), 0700)
	found, findErr := findBrowser(brave)
	_, snapErr := findBrowser(snap)
	ws := filepath.Join(temp, "ws")
	downloads := filepath.Join(temp, "downloads")
	_ = os.Mkdir(ws, 0700)
	_ = os.Mkdir(downloads, 0700)
	_ = os.WriteFile(filepath.Join(downloads, "proof"), []byte("x"), 0600)
	_ = os.Symlink(downloads, filepath.Join(ws, "loot"))
	quarantine := !moveDownloadsSafe(downloads, ws)
	f, _ := os.Open("/dev/null")
	extra, _ := syscall.Dup(int(f.Fd()))
	_, _, _ = syscall.Syscall(syscall.SYS_FCNTL, uintptr(extra), syscall.F_SETFD, 0)
	markExtraFDsCloexec()
	flags, _, _ := syscall.Syscall(syscall.SYS_FCNTL, uintptr(extra), syscall.F_GETFD, 0)
	syscall.Close(extra)
	f.Close()

	_, httpOK := parseHTTPConnect([]byte("CONNECT app.test:443 HTTP/1.1\r\nHost: app.test:443\r\n\r\n"))
	_, plusErr := parseHTTPConnect([]byte("CONNECT app.test:+443 HTTP/1.1\r\n\r\n"))
	_, leadingErr := parseHTTPConnect([]byte("CONNECT app.test:0443 HTTP/1.1\r\n\r\n"))
	_, getErr := parseHTTPConnect([]byte("GET / HTTP/1.1\r\nHost: app.test\r\n\r\n"))
	_, teErr := parseHTTPConnect([]byte("CONNECT app.test:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"))
	_, clErr := parseHTTPConnect([]byte("CONNECT app.test:443 HTTP/1.1\r\nContent-Length: 1\r\n\r\n"))
	_, hostErr := parseHTTPConnect([]byte("CONNECT app.test:443 HTTP/1.1\r\nHost: other.test:443\r\n\r\n"))
	_, foldErr := parseHTTPConnect([]byte("CONNECT app.test:443 HTTP/1.1\r\n Host: app.test:443\r\n\r\n"))
	_, extraErr := parseHTTPConnect([]byte("CONNECT app.test:443 HTTP/1.1\r\n\r\nX"))
	_, nulErr := parseHTTPConnect([]byte("CONNECT app.test:443 HTTP/1.1\r\nX: a\x00b\r\n\r\n"))
	httpServer, httpClient := net.Pipe()
	go func() {
		defer httpServer.Close()
		var b [3]byte
		io.ReadFull(httpServer, b[:])
		httpServer.Write([]byte{5, 0})
		req := make([]byte, 4+1+len("app.test")+2)
		io.ReadFull(httpServer, req)
		httpServer.Write(socksReply(2))
	}()
	deniedErr := socksConnect(httpClient, "app.test", 443)
	httpClient.Close()

	cases := []selfCase{
		{"REQ-OP-001", "bind real sólo en 127.0.0.1", loopOK}, {"REQ-OP-001", "host no-loopback rechazado", runServe(serveOptions{host: "0.0.0.0"}) != nil}, {"REQ-OP-001", "puertos e IDs acotados", validatePort(0, true) == nil && validatePort(0, false) != nil && validateContainerID(strings.Repeat("a", 64)) == nil && validateContainerID(strings.Repeat("A", 64)) != nil}, {"REQ-OP-001", "sock_name sin traversal", validateSockName("b-1.sock") == nil && validateSockName("../x") != nil}, {"REQ-OP-001", "TIME_WAIT ignorado", !tw && est && uid == 1000}, {"REQ-OP-001", "tcp6 dual-stack reconocido", v6ok && v6uid == os.Getuid()}, {"REQ-OP-001", "directorio 0700 y socket 0600", dirErr == nil && safeErr == nil}, {"REQ-OP-001", "symlink a socket rechazado", linkErr != nil}, {"REQ-OP-001", "archivo regular y socket 0660 rechazados", regularErr != nil && looseSockErr != nil}, {"REQ-OP-001", "symlink de directorio rechazado", dirLinkErr != nil}, {"REQ-OP-001", "directorios 0755 y 01700 rechazados", chmod755 == nil && chmod1700 == nil && mode755 != nil && mode1700 != nil},
		{"REQ-OP-002", "snapshot válido", policy.Version == 1}, {"REQ-OP-002", "claves mixtas rechazadas", mixedErr != nil}, {"REQ-OP-002", "JSON sobrante rechazado", trailingErr != nil}, {"REQ-OP-002", "scope sólo permite entradas", PolicyAllows(netip.MustParseAddr("10.42.1.5"), policy, nil) && !PolicyAllows(netip.MustParseAddr("192.0.2.5"), policy, nil)}, {"REQ-OP-002", "internet pública sí y privada no", PolicyAllows(netip.MustParseAddr("192.0.2.5"), internet, nil) && !PolicyAllows(netip.MustParseAddr("192.168.1.1"), internet, nil)}, {"REQ-OP-002", "IPs no canónicas prohibidas y propias", !nonCanonical && !PolicyAllows(netip.MustParseAddr("127.0.0.1"), policy, nil) && !PolicyAllows(netip.MustParseAddr("10.42.1.5"), policy, []netip.Prefix{netip.MustParsePrefix("10.42.1.5/32")})}, {"REQ-OP-002", "fib_trie multi-alias y prefijo", addrIn(netip.MustParseAddr("10.88.0.42"), nets) && addrIn(netip.MustParseAddr("10.88.0.2"), nets)}, {"REQ-OP-002", "DNS elegido pertenece al snapshot", choiceErr == nil && choice == "scope"},
		{"REQ-OP-003", "FQDN minúsculo estricto", validHostname("app.test") && !validHostname("APP.test") && !validHostname("localhost")}, {"REQ-OP-003", "FQDN sin DNS falla", noDNSErr != nil}, {"REQ-OP-003", "DNS A explícito válido", dnsErr == nil && len(answers) == 1 && answers[0] == netip.MustParseAddr("10.42.1.5")}, {"REQ-OP-003", "DNS ciclo rechazado", cycleErr != nil}, {"REQ-OP-003", "DNS truncado rechazado", truncErr != nil}, {"REQ-OP-003", "cache DNS 4096 fail-closed", fullErr != nil}, {"REQ-OP-003", "pin concurrente first-wins", first == second}, {"REQ-OP-003", "pin revalidado ante IP local", pinErr != nil}, {"REQ-OP-003", "BIND devuelve 0x07", bindCode == 7}, {"REQ-OP-003", "UDP ASSOCIATE devuelve 0x07", udpCode == 7}, {"REQ-OP-003", "IPv6 devuelve 0x08", v6Code == 8}, {"REQ-OP-003", "puerto cero devuelve 0x02", zeroCode == 2}, {"REQ-OP-003", "IP propia devuelve 0x02", localCode == 2}, {"REQ-OP-003", "fallo readLocals devuelve 0x02", fibCode == 2}, {"REQ-OP-003", "túnel inactivo sobrevive grace", selfSplice(true)}, {"REQ-OP-003", "semiabierto libera tras grace", selfSplice(false)}, {"REQ-OP-003", "pánico del dialer queda contenido", panicErr != nil},
		{"REQ-OP-007", "lote forward válido", fwdOK == nil && len(validForward) == 2}, {"REQ-OP-007", "bind privilegiado rechazado", privileged != nil}, {"REQ-OP-007", "bind duplicado rechazado", duplicate != nil}, {"REQ-OP-007", "target privilegiado exige bind", implicitPriv != nil}, {"REQ-OP-007", "hostname hostil rechazado", hostileFwd != nil},
		{"REQ-OP-008", "URL sólo HTTP/S", validateBrowserURL("https://app.test/") == nil && validateBrowserURL("file:///etc/passwd") != nil}, {"REQ-OP-008", "argv fuerza SOCKS", slices.Contains(argv, "--proxy-server=socks5://127.0.0.1:1080")}, {"REQ-OP-008", "argv fuerza <-loopback>", slices.Contains(argv, "--proxy-bypass-list=<-loopback>")}, {"REQ-OP-008", "Preferences fija downloads", prefs["default_directory"] == "/safe/downloads" && prefs["prompt_for_download"] == false}, {"REQ-OP-008", "binario regular aceptado", findErr == nil && found == brave}, {"REQ-OP-008", "wrapper Snap rechazado", snapErr != nil}, {"REQ-OP-008", "quarantine symlink y FDs CLOEXEC", quarantine && flags&syscall.FD_CLOEXEC != 0},
		{"REQ-OP-010", "CONNECT válido", httpOK == nil}, {"REQ-OP-010", "+443 y 0443 rechazados", plusErr != nil && leadingErr != nil}, {"REQ-OP-010", "GET clasificado 405", errors.Is(getErr, errMethodNotAllowed) && strings.Contains(httpMethodNotAllowed, "405")}, {"REQ-OP-010", "TE y Content-Length dan 400", teErr != nil && clErr != nil && strings.Contains(httpBad, "400")}, {"REQ-OP-010", "Host distinto y obs-fold rechazados", hostErr != nil && foldErr != nil}, {"REQ-OP-010", "bytes extra y NUL rechazados", extraErr != nil && nulErr != nil}, {"REQ-OP-010", "fuera de scope clasifica 403", errors.Is(deniedErr, errPolicyDenied) && strings.Contains(httpForbidden, "403")},
	}
	if len(cases) != 55 {
		return fmt.Errorf("selftest interno: %d casos", len(cases))
	}
	for _, c := range cases {
		if !c.ok {
			return fmt.Errorf("%s: %s", c.id, c.desc)
		}
		if _, err := fmt.Fprintf(w, "ok %s %s\n", c.id, c.desc); err != nil {
			return err
		}
	}
	_ = syscall.Close(dirfd)
	_ = unixLn.Close()
	return nil
}
