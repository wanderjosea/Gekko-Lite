package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"
)

var buildID = "dev"

func markExtraFDsCloexec() {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return
	}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err == nil && fd >= 3 {
			syscall.CloseOnExec(fd)
		}
	}
}

type serveOptions struct {
	policy, opID, sockDir, host, dns string
	port, httpPort                   int
	watchStdin                       bool
}
type forwardOptions struct {
	policy, opID, sockDir, dns string
	specs                      []string
}
type browserOptions struct {
	policy, opID, sockDir, dns, workspace, rawURL string
	port                                          int
}

func readPolicyFD(fd int) (string, error) {
	if fd != 3 {
		return "", errors.New("--policy-fd debe ser 3")
	}
	f := os.NewFile(uintptr(fd), "policy-fd")
	if f == nil {
		return "", errors.New("policy fd inválido")
	}
	raw, err := io.ReadAll(io.LimitReader(f, POLICY_FD_MAX_BYTES+1))
	closeErr := f.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	if len(raw) > POLICY_FD_MAX_BYTES {
		return "", errors.New("policy_token excede 96 KiB")
	}
	markExtraFDsCloexec()
	token := string(raw)
	if _, err = DecodePolicy(token); err != nil {
		return "", err
	}
	return token, nil
}

func splitFlags(args []string, allowed map[string]bool) (map[string]string, []string, error) {
	values := map[string]string{}
	rest := []string{}
	for i := 0; i < len(args); {
		if args[i] == "--" {
			rest = append(rest, args[i+1:]...)
			return values, rest, nil
		}
		if args[i] == "--watch-stdin" && allowed[args[i]] {
			values[args[i]] = "1"
			i++
			continue
		}
		if !allowed[args[i]] || i+1 >= len(args) {
			return nil, nil, fmt.Errorf("argumento inválido: %s", args[i])
		}
		if _, exists := values[args[i]]; exists {
			return nil, nil, fmt.Errorf("flag repetido: %s", args[i])
		}
		values[args[i]] = args[i+1]
		i += 2
	}
	return values, rest, nil
}
func required(v map[string]string, names ...string) error {
	for _, name := range names {
		if v[name] == "" {
			return fmt.Errorf("falta %s", name)
		}
	}
	return nil
}
func intFlag(v map[string]string, name string, def int) (int, error) {
	raw, ok := v[name]
	if !ok {
		return def, nil
	}
	if raw == "" || (len(raw) > 1 && raw[0] == '0') {
		return 0, fmt.Errorf("%s inválido", name)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("%s inválido", name)
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s inválido", name)
	}
	return n, nil
}

func main() {
	signal.Ignore(syscall.SIGPIPE)
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "gekko-op: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	markExtraFDsCloexec()
	if len(args) == 1 && args[0] == "--build-id" {
		fmt.Println(buildID)
		return nil
	}
	if len(args) == 1 && args[0] == "--daemon" {
		return runDaemon()
	}
	if len(args) == 1 && args[0] == "--resolve-a" {
		return runResolveA()
	}
	if len(args) == 1 && args[0] == "selftest" {
		return runSelftest(os.Stdout)
	}
	if len(args) >= 1 && args[0] == "--check-dns" {
		if len(args) != 4 || args[1] != "--policy-fd" {
			return errors.New("--check-dns requiere una IPv4")
		}
		fd, err := strconv.Atoi(args[2])
		if err != nil {
			return err
		}
		token, err := readPolicyFD(fd)
		if err != nil {
			return err
		}
		choice, err := CheckDNSChoice(token, args[3])
		if err != nil {
			return err
		}
		fmt.Println(choice)
		return nil
	}
	if len(args) < 1 {
		return errors.New("falta subcomando")
	}
	switch args[0] {
	case "serve":
		v, rest, err := splitFlags(args[1:], map[string]bool{"--policy-fd": true, "--op-id": true, "--sock-dir": true, "--host": true, "--port": true, "--http-port": true, "--dns": true, "--watch-stdin": true})
		if err != nil || len(rest) != 0 {
			if err != nil {
				return err
			}
			return errors.New("argumentos posicionales inesperados")
		}
		if err = required(v, "--policy-fd", "--op-id", "--sock-dir", "--host", "--port"); err != nil {
			return err
		}
		fd, err := strconv.Atoi(v["--policy-fd"])
		if err != nil {
			return err
		}
		token, err := readPolicyFD(fd)
		if err != nil {
			return err
		}
		port, err := intFlag(v, "--port", 0)
		if err != nil || validatePort(port, true) != nil {
			return errors.New("--port inválido")
		}
		httpPort := 0
		if _, hasHTTP := v["--http-port"]; hasHTTP {
			httpPort, err = intFlag(v, "--http-port", 0)
			if err != nil || validatePort(httpPort, false) != nil {
				return errors.New("--http-port inválido")
			}
			if port != 0 && httpPort == port {
				return errors.New("--http-port debe ser distinto de --port")
			}
		}
		return runServe(serveOptions{token, v["--op-id"], v["--sock-dir"], v["--host"], v["--dns"], port, httpPort, v["--watch-stdin"] == "1"})
	case "forward":
		v, rest, err := splitFlags(args[1:], map[string]bool{"--policy-fd": true, "--op-id": true, "--sock-dir": true, "--dns": true})
		if err != nil {
			return err
		}
		if err = required(v, "--policy-fd", "--op-id", "--sock-dir"); err != nil {
			return err
		}
		fd, err := strconv.Atoi(v["--policy-fd"])
		if err != nil {
			return err
		}
		token, err := readPolicyFD(fd)
		if err != nil {
			return err
		}
		return runForward(forwardOptions{token, v["--op-id"], v["--sock-dir"], v["--dns"], rest})
	case "browser":
		v, rest, err := splitFlags(args[1:], map[string]bool{"--policy-fd": true, "--op-id": true, "--sock-dir": true, "--workspace": true, "--port": true, "--dns": true})
		if err != nil {
			return err
		}
		if len(rest) > 1 {
			return errors.New("browser acepta una sola URL")
		}
		if err = required(v, "--policy-fd", "--op-id", "--sock-dir", "--workspace"); err != nil {
			return err
		}
		fd, err := strconv.Atoi(v["--policy-fd"])
		if err != nil {
			return err
		}
		token, err := readPolicyFD(fd)
		if err != nil {
			return err
		}
		port, err := intFlag(v, "--port", 0)
		if err != nil || validatePort(port, true) != nil {
			return errors.New("--port inválido")
		}
		rawURL := ""
		if len(rest) == 1 {
			rawURL = rest[0]
		}
		return runBrowser(browserOptions{token, v["--op-id"], v["--sock-dir"], v["--dns"], v["--workspace"], rawURL, port})
	default:
		return fmt.Errorf("subcomando inválido: %s", args[0])
	}
}
