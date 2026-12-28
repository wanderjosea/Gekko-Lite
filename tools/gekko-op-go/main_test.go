package main

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

func TestMarkExtraFDsCloexec(t *testing.T) {
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, 0)
	if errno != 0 {
		t.Fatal(errno)
	}
	markExtraFDsCloexec()
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if errno != 0 || flags&syscall.FD_CLOEXEC == 0 {
		t.Fatalf("flags=%x errno=%v", flags, errno)
	}
	cmd := exec.Command("/bin/sh", "-c", "test ! -e /proc/self/fd/$CHECK_FD")
	cmd.Env = append(os.Environ(), fmt.Sprintf("CHECK_FD=%d", fd))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fd heredado: %s: %v", out, err)
	}
}
