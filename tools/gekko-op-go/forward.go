package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type forwardSpec struct {
	BindPort   int
	Target     string
	TargetPort int
}
type preparedForward struct {
	forwardSpec
	IP netip.Addr
}

func parseDecimalPort(text string) (int, error) {
	if text == "" || strings.HasPrefix(text, "+") || strings.HasPrefix(text, "-") {
		return 0, errors.New("puerto inválido")
	}
	for _, c := range text {
		if c < '0' || c > '9' {
			return 0, errors.New("puerto inválido")
		}
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > 65535 {
		return 0, errors.New("puerto inválido")
	}
	return n, nil
}

func ParseForwardSpecs(values []string) ([]forwardSpec, error) {
	if len(values) == 0 {
		return nil, errors.New("forward necesita al menos un destino")
	}
	out := make([]forwardSpec, 0, len(values))
	seen := map[int]bool{}
	for _, value := range values {
		parts := strings.Split(value, ":")
		if len(parts) != 2 && len(parts) != 3 {
			return nil, fmt.Errorf("forward inválido %q: usa [bind_port:]target:target_port", value)
		}
		for _, p := range parts {
			if p == "" {
				return nil, fmt.Errorf("forward inválido %q", value)
			}
		}
		explicit := len(parts) == 3
		target := parts[0]
		targetText := parts[1]
		bindText := targetText
		if explicit {
			bindText, target, targetText = parts[0], parts[1], parts[2]
		}
		bind, err := parseDecimalPort(bindText)
		if err != nil {
			return nil, fmt.Errorf("forward inválido %q: los puertos deben ser decimales", value)
		}
		targetPort, err := parseDecimalPort(targetText)
		if err != nil {
			return nil, fmt.Errorf("forward inválido %q: los puertos deben ser decimales", value)
		}
		if bind < 1024 {
			if !explicit {
				return nil, fmt.Errorf("target_port %d es privilegiado: declara un puerto local explícito >= 1024", targetPort)
			}
			return nil, errors.New("el puerto local debe ser >= 1024")
		}
		if _, ok := canonicalIPv4(target); !ok && !validHostname(target) {
			return nil, fmt.Errorf("target inválido %q: usa IPv4 canónica o FQDN minúsculo", target)
		}
		if seen[bind] {
			return nil, fmt.Errorf("puerto local repetido: %d", bind)
		}
		seen[bind] = true
		out = append(out, forwardSpec{bind, target, targetPort})
	}
	return out, nil
}

func resolveInContainer(opID, policy, dns, target string) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), DNS_TIMEOUT*2)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "exec", "-i", opID, containerBinary, "--resolve-a")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return netip.Addr{}, err
	}
	if err = cmd.Start(); err != nil {
		return netip.Addr{}, err
	}
	cfg := daemonConfig{BuildID: buildID, Policy: policy, DNS: dns, Target: target}
	raw, _ := json.Marshal(cfg)
	_, _ = stdin.Write(append(raw, '\n'))
	stdin.Close()
	if err = cmd.Wait(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if len(detail) > 512 {
			detail = detail[:512]
		}
		return netip.Addr{}, fmt.Errorf("no se pudo resolver %s dentro de gekko-op (%s)", target, detail)
	}
	addr, ok := canonicalIPv4(strings.TrimSpace(stdout.String()))
	if !ok {
		return netip.Addr{}, fmt.Errorf("gekko-op devolvió una IPv4 inválida para %s", target)
	}
	return addr, nil
}

func prepareForwards(specs []forwardSpec, policy Policy, token, dns, opID string) ([]preparedForward, error) {
	resolved := map[string]netip.Addr{}
	out := make([]preparedForward, 0, len(specs))
	for _, spec := range specs {
		addr, ok := canonicalIPv4(spec.Target)
		if !ok {
			addr, ok = policy.Pairs[spec.Target]
		}
		if !ok {
			if dns == "" {
				return nil, fmt.Errorf("nombre sin par aprobado ni --dns: %s", spec.Target)
			}
			addr, ok = resolved[spec.Target]
			if !ok {
				var err error
				addr, err = resolveInContainer(opID, token, dns, spec.Target)
				if err != nil {
					return nil, err
				}
				resolved[spec.Target] = addr
			}
		}
		if !PolicyAllows(addr, policy, nil) {
			return nil, fmt.Errorf("destino rechazado por policy: %s", spec.Target)
		}
		out = append(out, preparedForward{spec, addr})
	}
	return out, nil
}

func runForward(o forwardOptions) error {
	specs, err := ParseForwardSpecs(o.specs)
	if err != nil {
		return err
	}
	policy, err := DecodePolicy(o.policy)
	if err != nil {
		return err
	}
	p, err := startDaemon(o.opID, o.sockDir, o.policy, o.dns)
	if err != nil {
		return err
	}
	defer p.stop()
	prepared, err := prepareForwards(specs, policy, o.policy, o.dns, o.opID)
	if err != nil {
		return err
	}
	listeners := make([]net.Listener, 0, len(prepared))
	for _, item := range prepared {
		ln, _, err := listenLoopback(item.BindPort)
		if err != nil {
			for _, l := range listeners {
				l.Close()
			}
			return err
		}
		listeners = append(listeners, ln)
	}
	defer func() {
		for _, l := range listeners {
			l.Close()
		}
	}()
	for i, item := range prepared {
		it := item
		go acceptLoop(listeners[i], func(client net.Conn) {
			defer client.Close()
			if !IsSameUserPeer(client, it.BindPort) {
				return
			}
			ctx, cancel := contextTimeout()
			defer cancel()
			up, err := dialUnixSafe(ctx, p.dirfd, p.sockName, os.Getuid())
			if err != nil {
				return
			}
			defer up.Close()
			if socksConnect(up, it.IP.String(), it.TargetPort) != nil {
				return
			}
			splice(client, up)
		})
		fmt.Printf("forward: 127.0.0.1:%d -> %s (%s:%d)\n", item.BindPort, item.Target, item.IP, item.TargetPort)
	}
	fmt.Fprintln(os.Stderr, "forward: AVISO: procesos locales del mismo UID pueden usar estos puertos; para HTTP/S usa browser")
	return waitHost(p, false)
}

var _ = syscall.SIGPIPE
var _ = time.Second
