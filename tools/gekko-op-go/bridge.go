package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const containerBinary = "/usr/local/libexec/gekko-op/gekko-op"

type daemonProcess struct {
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	done     chan struct{}
	waitErr  error
	sockName string
	dirfd    int
	stderr   *lockedBuffer
	once     sync.Once
}
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *lockedBuffer) snippet() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.b.String()
	if len(s) > 512 {
		s = s[:512]
	}
	return strings.TrimSpace(s)
}

func startDaemon(opID, sockDir, policy, dns string) (*daemonProcess, error) {
	if err := validateContainerID(opID); err != nil {
		return nil, err
	}
	if _, err := DecodePolicy(policy); err != nil {
		return nil, err
	}
	uid, gid := os.Getuid(), os.Getgid()
	dfd, err := openSockDir(sockDir, uid)
	if err != nil {
		return nil, err
	}
	sockName := "b-" + strconv.Itoa(os.Getpid()) + "-" + randomHex(8) + ".sock"
	cmd := exec.Command("docker", "exec", "-i", opID, containerBinary, "--daemon")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		syscall.Close(dfd)
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		syscall.Close(dfd)
		return nil, err
	}
	errbuf := &lockedBuffer{}
	cmd.Stderr = errbuf
	if err = cmd.Start(); err != nil {
		syscall.Close(dfd)
		return nil, err
	}
	cfg := daemonConfig{BuildID: buildID, SockName: sockName, UID: uid, GID: gid, Policy: policy, DNS: dns}
	line, _ := json.Marshal(cfg)
	if _, err = stdin.Write(append(line, '\n')); err != nil {
		cmd.Process.Kill()
		syscall.Close(dfd)
		return nil, err
	}
	ready := make(chan string, 1)
	reader := bufio.NewReader(stdout)
	go func() {
		line, er := reader.ReadString('\n')
		if er != nil {
			ready <- ""
		} else {
			ready <- line
		}
		_, _ = io.Copy(io.Discard, reader)
	}()
	select {
	case line := <-ready:
		if line != "READY\n" {
			stdin.Close()
			cmd.Process.Kill()
			syscall.Close(dfd)
			return nil, fmt.Errorf("el demonio no arrancó (%s)", errbuf.snippet())
		}
	case <-time.After(DAEMON_READY_TIMEOUT):
		stdin.Close()
		cmd.Process.Kill()
		syscall.Close(dfd)
		return nil, errors.New("timeout esperando READY")
	}
	p := &daemonProcess{cmd: cmd, stdin: stdin, done: make(chan struct{}), sockName: sockName, dirfd: dfd, stderr: errbuf}
	go func() { p.waitErr = cmd.Wait(); close(p.done) }()
	return p, nil
}

func (p *daemonProcess) stop() {
	p.once.Do(func() {
		p.stdin.Close()
		select {
		case <-p.done:
		case <-time.After(3 * time.Second):
			_ = p.cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-p.done:
			case <-time.After(2 * time.Second):
				_ = p.cmd.Process.Kill()
				<-p.done
			}
		}
		_ = unlinkat(p.dirfd, p.sockName)
		syscall.Close(p.dirfd)
	})
}

func randomHex(n int) string {
	const h = "0123456789abcdef"
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	out := make([]byte, n*2)
	for i, b := range raw {
		out[i*2] = h[b>>4]
		out[i*2+1] = h[b&15]
	}
	return string(out)
}

func listenLoopback(port int) (net.Listener, int, error) {
	if err := validatePort(port, true); err != nil {
		return nil, 0, err
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return nil, 0, err
	}
	actual := ln.Addr().(*net.TCPAddr).Port
	return ln, actual, nil
}

func acceptLoop(ln net.Listener, handler func(net.Conn)) {
	acceptLoopWithLimit(ln, handler, MAX_CONNECTIONS)
}

func acceptLoopWithLimit(ln net.Listener, handler func(net.Conn), limit int) {
	sem := make(chan struct{}, limit)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
			go func() { defer func() { _ = recover(); <-sem }(); handler(conn) }()
		default:
			_ = conn.Close()
		}
	}
}

func handleSOCKSBridge(client net.Conn, port int, p *daemonProcess) {
	defer client.Close()
	if !IsSameUserPeer(client, port) {
		return
	}
	ctx, cancel := contextTimeout()
	defer cancel()
	up, err := dialUnixSafe(ctx, p.dirfd, p.sockName, os.Getuid())
	if err != nil {
		return
	}
	defer up.Close()
	splice(client, up)
}

func runServe(o serveOptions) error {
	if o.host != "127.0.0.1" {
		return errors.New("el puente sólo escucha en 127.0.0.1")
	}
	socks, socksPort, err := listenLoopback(o.port)
	if err != nil {
		return err
	}
	defer socks.Close()
	var httpLn net.Listener
	httpPort := 0
	if o.httpPort > 0 {
		if o.httpPort == o.port && o.port != 0 {
			return errors.New("--http-port debe ser distinto de --port")
		}
		httpLn, httpPort, err = listenLoopback(o.httpPort)
		if err != nil {
			return err
		}
		defer httpLn.Close()
	}
	p, err := startDaemon(o.opID, o.sockDir, o.policy, o.dns)
	if err != nil {
		return err
	}
	defer p.stop()
	go acceptLoop(socks, func(c net.Conn) { handleSOCKSBridge(c, socksPort, p) })
	if httpLn != nil {
		go acceptLoop(httpLn, func(c net.Conn) { handleHTTPConn(c, httpPort, p.dirfd, p.sockName, os.Getuid()) })
	}
	fmt.Printf("socks5h://127.0.0.1:%d\n", socksPort)
	if httpPort > 0 {
		fmt.Fprintf(os.Stderr, "http://127.0.0.1:%d\n", httpPort)
	}
	return waitHost(p, o.watchStdin)
}

func waitHost(p *daemonProcess, watch bool) error {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sig)
	var eof <-chan struct{}
	if watch {
		ch := make(chan struct{})
		eof = ch
		go func() { _, _ = io.Copy(io.Discard, os.Stdin); close(ch) }()
	}
	select {
	case <-sig:
		return nil
	case <-eof:
		return nil
	case <-p.done:
		detail := p.stderr.snippet()
		if detail != "" {
			return fmt.Errorf("el contenedor se detuvo: %v: %s", p.waitErr, detail)
		}
		return fmt.Errorf("el contenedor se detuvo: %v", p.waitErr)
	}
}
