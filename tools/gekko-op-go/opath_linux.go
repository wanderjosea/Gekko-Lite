//go:build linux && (amd64 || arm64 || 386 || arm || riscv64)

package main

import "syscall"

const O_PATH = 0x200000

func openCloexec(path string, flags int, mode uint32) (int, error) {
	return syscall.Open(path, flags|syscall.O_CLOEXEC, mode)
}

func openatCloexec(dirfd int, path string, flags int, mode uint32) (int, error) {
	return syscall.Openat(dirfd, path, flags|syscall.O_CLOEXEC, mode)
}
