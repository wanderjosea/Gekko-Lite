package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"syscall"
)

const containerSockDir = "/run/gekko-op"

func verifySockDirFD(fd, uid int) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return errors.New("la ruta de sockets no es un directorio")
	}
	if int(st.Uid) != uid {
		return errors.New("el directorio de sockets no pertenece al operador")
	}
	if st.Mode&07777 != 0700 {
		return errors.New("el directorio de sockets debe tener modo exacto 0700")
	}
	return nil
}

func openSockDir(path string, uid int) (int, error) {
	fd, err := openCloexec(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	if err = verifySockDirFD(fd, uid); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

func openVerifiedSocketFD(dirfd int, name string, uid int) (int, error) {
	if err := validateSockName(name); err != nil {
		return -1, err
	}
	fd, err := openatCloexec(dirfd, name, O_PATH|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	var st syscall.Stat_t
	if err = syscall.Fstat(fd, &st); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFSOCK || int(st.Uid) != uid || st.Mode&07077 != 0 {
		syscall.Close(fd)
		return -1, errors.New("socket Unix inseguro")
	}
	return fd, nil
}

func dialUnixSafe(ctx context.Context, dirfd int, name string, uid int) (net.Conn, error) {
	if err := verifySockDirFD(dirfd, uid); err != nil {
		return nil, err
	}
	fd, err := openVerifiedSocketFD(dirfd, name, uid)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	d := net.Dialer{}
	return d.DialContext(ctx, "unix", fmt.Sprintf("/proc/self/fd/%d", fd))
}

func unlinkat(dirfd int, name string) error { return syscall.Unlinkat(dirfd, name) }

func createUnixListener(name string, uid, gid int) (*net.UnixListener, int, error) {
	if err := validateSockName(name); err != nil {
		return nil, -1, err
	}
	dfd, err := openSockDir(containerSockDir, uid)
	if err != nil {
		return nil, -1, err
	}
	_ = unlinkat(dfd, name)
	path := filepath.Join(containerSockDir, name)
	addr := &net.UnixAddr{Name: path, Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		syscall.Close(dfd)
		return nil, -1, err
	}
	ln.SetUnlinkOnClose(false)
	if err = syscall.Fchownat(dfd, name, uid, gid, 0x100); err != nil {
		ln.Close()
		_ = unlinkat(dfd, name)
		syscall.Close(dfd)
		return nil, -1, err
	}
	fd, err := openatCloexec(dfd, name, O_PATH|syscall.O_NOFOLLOW, 0)
	if err != nil {
		ln.Close()
		_ = unlinkat(dfd, name)
		syscall.Close(dfd)
		return nil, -1, err
	}
	var st syscall.Stat_t
	if err = syscall.Fstat(fd, &st); err == nil && st.Mode&syscall.S_IFMT == syscall.S_IFSOCK {
		_ = syscall.Chmod(fmt.Sprintf("/proc/self/fd/%d", fd), 0600)
	}
	syscall.Close(fd)
	vfd, err := openVerifiedSocketFD(dfd, name, uid)
	if err != nil {
		ln.Close()
		_ = unlinkat(dfd, name)
		syscall.Close(dfd)
		return nil, -1, err
	}
	syscall.Close(vfd)
	return ln, dfd, nil
}
