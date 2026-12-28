package main

import (
	"fmt"
	"os"
	"testing"
)

func TestPeerUIDTables(t *testing.T) {
	uid := os.Getuid()
	local := tcpAddress("127.0.0.1", 54321)
	server := tcpAddress("127.0.0.1", 1080)
	table := fmt.Sprintf("0: %s %s 06 0 0 0 0 0\n1: %s %s 01 0 0 0 %d 0\n", local, server, local, server, uid)
	got, ok := peerUID(table, "127.0.0.1", 54321, 1080, false)
	if !ok || got != uid {
		t.Fatalf("%d %v", got, ok)
	}
	v6 := fmt.Sprintf("1: %s %s 01 0 0 0 %d 0\n", tcp6V4MappedAddress("127.0.0.1", 54321), tcp6V4MappedAddress("127.0.0.1", 1080), uid)
	got, ok = peerUID(v6, "127.0.0.1", 54321, 1080, true)
	if !ok || got != uid {
		t.Fatalf("v6 %d %v", got, ok)
	}
}
