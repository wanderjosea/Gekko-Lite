package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestUnixSocketSafe(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ok.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ln.SetUnlinkOnClose(false)
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	dfd, err := openSockDir(dir, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(dfd)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := dialUnixSafe(ctx, dfd, "ok.sock", os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	accepted.Close()
	if err = os.Symlink(path, filepath.Join(dir, "link.sock")); err != nil {
		t.Fatal(err)
	}
	if _, err = dialUnixSafe(ctx, dfd, "link.sock", os.Getuid()); err == nil {
		t.Fatal("followed symlink")
	}
	if err = os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err = verifySockDirFD(dfd, os.Getuid()); err == nil {
		t.Fatal("accepted mode 0755")
	}
}
