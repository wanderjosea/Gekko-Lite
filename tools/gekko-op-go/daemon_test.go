package main

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestStrictDaemonJSON(t *testing.T) {
	old := buildID
	buildID = "test-build"
	defer func() { buildID = old }()
	good := "{\"build_id\":\"test-build\",\"sock_name\":\"a.sock\",\"uid\":1,\"gid\":1,\"policy\":\"x\",\"dns\":\"\"}\n"
	if _, err := readConfigLine(bufio.NewReader(strings.NewReader(good))); err != nil {
		t.Fatal(err)
	}
	bad := []string{"", "{}", "{\"build_id\":\"test-build\",\"build_id\":\"test-build\"}\n", "{\"build_id\":\"test-build\",\"unknown\":1}\n", "{\"build_id\":\"other\"}\n", "{} trailing\n"}
	for _, raw := range bad {
		if _, err := readConfigLine(bufio.NewReader(strings.NewReader(raw))); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}

func TestDaemonConfigReadIsBounded(t *testing.T) {
	r := bufio.NewReaderSize(strings.NewReader(strings.Repeat("x", 128*1024+3)), 128*1024+2)
	if _, err := readConfigLine(r); err == nil {
		t.Fatal("entrada sin newline excedida aceptada")
	}
}

func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan *net.TCPConn, 1)
	go func() { c, _ := ln.AcceptTCP(); accepted <- c }()
	client, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	_ = ln.Close()
	return client, server
}

func TestSpliceGraceStartsAfterFirstEOF(t *testing.T) {
	aClient, aServer := tcpPair(t)
	bClient, bServer := tcpPair(t)
	defer aClient.Close()
	defer bClient.Close()
	done := make(chan struct{})
	go func() { spliceGrace(aServer, bServer, 40*time.Millisecond); close(done) }()
	time.Sleep(120 * time.Millisecond)
	_ = aClient.SetDeadline(time.Now().Add(time.Second))
	_ = bClient.SetDeadline(time.Now().Add(time.Second))
	if _, err := aClient.Write([]byte("ab")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(bClient, buf); err != nil || string(buf) != "ab" {
		t.Fatalf("ida %q %v", buf, err)
	}
	if _, err := bClient.Write([]byte("cd")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(aClient, buf); err != nil || string(buf) != "cd" {
		t.Fatalf("vuelta %q %v", buf, err)
	}
	_ = aClient.Close()
	_ = bClient.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("splice no terminó")
	}
}

func TestSpliceGraceReleasesSemiOpen(t *testing.T) {
	aClient, aServer := tcpPair(t)
	bClient, bServer := tcpPair(t)
	defer aClient.Close()
	defer bClient.Close()
	done := make(chan struct{})
	go func() { spliceGrace(aServer, bServer, 40*time.Millisecond); close(done) }()
	if err := aClient.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
		t.Fatal("semiabierto no liberó cupo")
	}
}

func TestPinnedDNSIsRevalidated(t *testing.T) {
	p := Policy{Version: 1, Egress: "scope", Entries: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, Pairs: map[string]netip.Addr{}}
	pins := newDNSPins()
	if _, err := pins.pin("app.test", netip.MustParseAddr("10.1.2.3")); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveTarget("app.test", p, "192.0.2.53", pins, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveTarget("app.test", p, "192.0.2.53", pins, []netip.Prefix{netip.MustParsePrefix("10.1.2.3/32")}); err == nil {
		t.Fatal("pin local aceptado")
	}
}

func TestDaemonConnectionFailsClosedWhenLocalsFail(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	p := Policy{Version: 1, Egress: "scope", Entries: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, Pairs: map[string]netip.Addr{}}
	go handleDaemonConnWith(server, p, "", newDNSPins(), func() ([]netip.Prefix, error) { return nil, errors.New("fib") }, func(netip.Addr, int) (net.Conn, error) { t.Error("dial inesperado"); return nil, errors.New("dial") }, time.Millisecond)
	_ = client.SetDeadline(time.Now().Add(time.Second))
	if _, err := client.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(client, greet); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte{5, 1, 0, 1, 10, 1, 2, 3, 0, 80}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 2 {
		t.Fatalf("reply=%x", reply)
	}
}

func TestDaemonAllowsIPv4AndApprovedPair(t *testing.T) {
	p := Policy{Version: 1, Egress: "scope", Entries: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, Pairs: map[string]netip.Addr{"app.test": netip.MustParseAddr("10.1.2.3")}}
	read := func() ([]netip.Prefix, error) { return nil, nil }
	for _, tc := range []struct {
		atyp    byte
		address []byte
	}{{1, []byte{10, 1, 2, 3}}, {3, append([]byte{8}, []byte("app.test")...)}} {
		var peer net.Conn
		code, err := selfSOCKSCode(1, tc.atyp, tc.address, 80, p, read, func(netip.Addr, int) (net.Conn, error) {
			server, client := net.Pipe()
			peer = client
			return server, nil
		})
		if peer != nil {
			peer.Close()
		}
		if err != nil || code != 0 {
			t.Fatalf("code=%d err=%v", code, err)
		}
	}
	if _, err := selfSOCKSCode(1, 1, []byte{10, 1, 2, 3}, 80, p, read, func(netip.Addr, int) (net.Conn, error) { panic("dial") }); err == nil {
		t.Fatal("pánico del dialer no cerró la conexión")
	}
}
