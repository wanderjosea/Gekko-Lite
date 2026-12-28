package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	POLICY_MAX_BYTES     = 64 * 1024
	MAX_CONNECTIONS      = 256
	HANDSHAKE_TIMEOUT    = 10 * time.Second
	CONNECT_TIMEOUT      = 10 * time.Second
	HALF_CLOSE_GRACE     = 5 * time.Second
	DAEMON_READY_TIMEOUT = 10 * time.Second
	MAX_DNS_CACHE        = 4096
	DNS_TIMEOUT          = 3 * time.Second
	DNS_MAX_RECORDS      = 64
	DNS_MAX_CNAME        = 8
	POLICY_FD_MAX_BYTES  = 96 * 1024
)

var (
	containerIDRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sockNameRE    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	hostnameRE    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

var forbiddenIPv4 = mustPrefixes("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4")
var privateIPv4 = mustPrefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4")

func mustPrefixes(values ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(values))
	for i, value := range values {
		out[i] = netip.MustParsePrefix(value)
	}
	return out
}

type Policy struct {
	Version int
	Egress  string
	Entries []netip.Prefix
	Pairs   map[string]netip.Addr
}
type policyWire struct {
	Version int        `json:"version"`
	Egress  string     `json:"egress"`
	Entries []string   `json:"entries"`
	Pairs   [][]string `json:"pairs"`
}

func canonicalIPv4(text string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(text)
	if err != nil || !addr.Is4() || addr.String() != text {
		return netip.Addr{}, false
	}
	return addr, true
}

func validHostname(name string) bool {
	if len(name) > 253 || !hostnameRE.MatchString(name) {
		return false
	}
	last := name[strings.LastIndexByte(name, '.')+1:]
	_, err := strconv.Atoi(last)
	return err != nil
}

func validateContainerID(id string) error {
	if !containerIDRE.MatchString(id) {
		return errors.New("el ID del contenedor debe tener 64 caracteres hexadecimales minúsculos")
	}
	return nil
}
func validateSockName(name string) error {
	if name == "." || name == ".." || !sockNameRE.MatchString(name) {
		return fmt.Errorf("nombre de socket inválido: %q", name)
	}
	return nil
}
func validatePort(port int, zero bool) error {
	min := 1
	if zero {
		min = 0
	}
	if port < min || port > 65535 {
		return fmt.Errorf("puerto inválido: %d", port)
	}
	return nil
}

func DecodePolicy(token string) (Policy, error) {
	bad := func() (Policy, error) { return Policy{}, errors.New("snapshot de policy inválido") }
	if token == "" || !regexp.MustCompile(`^[A-Za-z0-9_-]+$`).MatchString(token) {
		return bad()
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil {
		return bad()
	}
	if len(raw) > POLICY_MAX_BYTES {
		return Policy{}, errors.New("snapshot de policy demasiado grande")
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return bad()
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil || len(keys) != 4 {
		return bad()
	}
	for _, key := range []string{"version", "egress", "entries", "pairs"} {
		if _, ok := keys[key]; !ok {
			return bad()
		}
	}
	var wire policyWire
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if dec.Decode(&wire) != nil || dec.Decode(new(any)) != io.EOF || wire.Version != 1 || (wire.Egress != "scope" && wire.Egress != "internet") || wire.Entries == nil || wire.Pairs == nil {
		return bad()
	}
	p := Policy{Version: 1, Egress: wire.Egress, Pairs: map[string]netip.Addr{}}
	for _, text := range wire.Entries {
		var prefix netip.Prefix
		if addr, ok := canonicalIPv4(text); ok {
			prefix = netip.PrefixFrom(addr, 32)
		} else {
			prefix, err = netip.ParsePrefix(text)
			if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.String() != text {
				return Policy{}, errors.New("entrada de policy inválida")
			}
		}
		p.Entries = append(p.Entries, prefix)
	}
	for _, pair := range wire.Pairs {
		if len(pair) != 2 {
			return bad()
		}
		addr, ok := canonicalIPv4(pair[0])
		if !ok || !validHostname(pair[1]) {
			return bad()
		}
		if _, exists := p.Pairs[pair[1]]; !exists {
			p.Pairs[pair[1]] = addr
		}
	}
	return p, nil
}

func addrIn(addr netip.Addr, nets []netip.Prefix) bool {
	for _, n := range nets {
		if n.Contains(addr) {
			return true
		}
	}
	return false
}
func allowedTarget(addr netip.Addr, locals []netip.Prefix) bool {
	return addr.Is4() && !addrIn(addr, forbiddenIPv4) && !addrIn(addr, locals)
}
func PolicyAllows(addr netip.Addr, policy Policy, locals []netip.Prefix) bool {
	if !allowedTarget(addr, locals) {
		return false
	}
	if addrIn(addr, policy.Entries) {
		return true
	}
	return policy.Egress == "internet" && !addrIn(addr, privateIPv4)
}

func CheckDNSChoice(token, dns string) (string, error) {
	p, err := DecodePolicy(token)
	if err != nil {
		return "", err
	}
	addr, ok := canonicalIPv4(dns)
	if !ok || addrIn(addr, forbiddenIPv4) {
		return "", errors.New("resolvedor DNS inválido o prohibido")
	}
	if addrIn(addr, p.Entries) {
		return "scope", nil
	}
	if p.Egress == "internet" && !addrIn(addr, privateIPv4) {
		return "public", nil
	}
	return "", errors.New("el resolvedor DNS no está permitido por la policy activa")
}

var fibLocalRE = regexp.MustCompile(`^/(\d{1,2})\s+host\s+LOCAL\b`)

func ParseLocalIPv4s(text string) []netip.Prefix {
	set := map[netip.Prefix]struct{}{}
	var leaf netip.Addr
	have := false
	for _, raw := range strings.Split(text, "\n") {
		s := strings.TrimSpace(raw)
		if strings.HasPrefix(s, "|-- ") {
			f := strings.Fields(strings.TrimSpace(strings.TrimPrefix(s, "|-- ")))
			have = false
			if len(f) > 0 {
				leaf, have = canonicalIPv4(f[0])
			}
			continue
		}
		if strings.HasPrefix(s, "+--") || strings.HasSuffix(s, ":") {
			have = false
			continue
		}
		m := fibLocalRE.FindStringSubmatch(s)
		if have && m != nil {
			bits, _ := strconv.Atoi(m[1])
			if bits <= 32 {
				set[netip.PrefixFrom(leaf, bits).Masked()] = struct{}{}
			}
		}
	}
	out := make([]netip.Prefix, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	return out
}
func ReadLocalIPv4s() ([]netip.Prefix, error) {
	raw, err := os.ReadFile("/proc/net/fib_trie")
	if err != nil {
		return nil, err
	}
	nets := ParseLocalIPv4s(string(raw))
	if !addrIn(netip.MustParseAddr("127.0.0.1"), nets) {
		return nil, errors.New("/proc/net/fib_trie no contiene loopback local")
	}
	return nets, nil
}
