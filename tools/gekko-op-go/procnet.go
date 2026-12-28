package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

func tcpAddress(ip string, port int) string {
	v := net.ParseIP(ip).To4()
	if v == nil {
		return ""
	}
	return fmt.Sprintf("%02X%02X%02X%02X:%04X", v[3], v[2], v[1], v[0], port)
}
func tcp6V4MappedAddress(ip string, port int) string {
	v := net.ParseIP(ip).To4()
	if v == nil {
		return ""
	}
	return fmt.Sprintf("0000000000000000FFFF0000%02X%02X%02X%02X:%04X", v[3], v[2], v[1], v[0], port)
}
func lookupUID(table, local, remote string) (int, bool) {
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) > 7 && f[1] == local && f[2] == remote && f[3] != "06" {
			uid, err := strconv.Atoi(f[7])
			return uid, err == nil
		}
	}
	return 0, false
}
func peerUID(table, clientIP string, clientPort, serverPort int, v6 bool) (int, bool) {
	if net.ParseIP(clientIP).To4() == nil {
		return 0, false
	}
	if v6 {
		return lookupUID(table, tcp6V4MappedAddress(clientIP, clientPort), tcp6V4MappedAddress("127.0.0.1", serverPort))
	}
	return lookupUID(table, tcpAddress(clientIP, clientPort), tcpAddress("127.0.0.1", serverPort))
}
func IsSameUserPeer(conn net.Conn, serverPort int) bool {
	remote, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || remote.IP.String() != "127.0.0.1" || remote.Port < 1 || serverPort < 1 {
		return false
	}
	for _, item := range []struct {
		path string
		v6   bool
	}{{"/proc/net/tcp", false}, {"/proc/net/tcp6", true}} {
		raw, err := os.ReadFile(item.path)
		if err != nil {
			continue
		}
		if uid, found := peerUID(string(raw), "127.0.0.1", remote.Port, serverPort, item.v6); found {
			return uid == os.Getuid()
		}
	}
	return false
}
