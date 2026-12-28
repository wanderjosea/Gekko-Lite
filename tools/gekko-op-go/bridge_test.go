package main

import (
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type queuedListener struct{ connections chan net.Conn }

func (l *queuedListener) Accept() (net.Conn, error) {
	c, ok := <-l.connections
	if !ok {
		return nil, errors.New("closed")
	}
	return c, nil
}
func (l *queuedListener) Close() error   { close(l.connections); return nil }
func (l *queuedListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestAcceptLoopRejectsAboveLimit(t *testing.T) {
	ln := &queuedListener{connections: make(chan net.Conn, 3)}
	release := make(chan struct{})
	var started atomic.Int32
	for i := 0; i < 3; i++ {
		server, client := net.Pipe()
		ln.connections <- server
		if i == 2 {
			defer client.Close()
			go acceptLoopWithLimit(ln, func(c net.Conn) { started.Add(1); <-release; c.Close() }, 2)
			_ = client.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("esperaba io.EOF en conexión excedente, recibió: %v", err)
			}
		} else {
			defer client.Close()
		}
	}
	deadline := time.Now().Add(time.Second)
	for started.Load() != 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if started.Load() != 2 {
		t.Fatalf("started=%d", started.Load())
	}
	close(release)
	_ = ln.Close()
}
