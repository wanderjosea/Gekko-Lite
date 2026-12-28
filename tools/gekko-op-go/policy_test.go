package main

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func policyToken(t *testing.T, egress string, entries []string, pairs [][]string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"version": 1, "egress": egress, "entries": entries, "pairs": pairs})
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func TestPolicyParityBoundaries(t *testing.T) {
	token := policyToken(t, "scope", []string{"10.42.0.0/16", "192.0.2.5"}, [][]string{{"10.42.1.5", "app.test"}, {"10.42.1.6", "app.test"}})
	p, err := DecodePolicy(token)
	if err != nil {
		t.Fatal(err)
	}
	if p.Pairs["app.test"].String() != "10.42.1.5" {
		t.Fatal("first pair did not win")
	}
	for _, test := range []struct {
		ip   string
		want bool
	}{{"10.42.1.5", true}, {"192.0.2.5", true}, {"192.0.2.6", false}, {"127.0.0.1", false}, {"010.0.0.1", false}} {
		addr, ok := canonicalIPv4(test.ip)
		got := ok && PolicyAllows(addr, p, nil)
		if got != test.want {
			t.Fatalf("%s got %v", test.ip, got)
		}
	}
	internet, _ := DecodePolicy(policyToken(t, "internet", []string{}, [][]string{}))
	if !PolicyAllows(netip.MustParseAddr("192.0.2.10"), internet, nil) || PolicyAllows(netip.MustParseAddr("192.168.1.1"), internet, nil) {
		t.Fatal("internet policy mismatch")
	}
}

func TestPolicyRejectsMalformed(t *testing.T) {
	invalidRaw := []string{"", "%%%", base64.RawURLEncoding.EncodeToString([]byte(`{"version":1,"version":1,"egress":"scope","entries":[],"pairs":[]}`)), base64.RawURLEncoding.EncodeToString([]byte(`{"version":1,"egress":"scope","entries":["10.1"],"pairs":[]}`)), base64.RawURLEncoding.EncodeToString([]byte(`{"version":1,"egress":"scope","entries":[],"pairs":[],"extra":1}`))}
	for _, token := range invalidRaw {
		if _, err := DecodePolicy(token); err == nil {
			t.Fatalf("accepted %q", token)
		}
	}
}

func TestPolicyRejectsMixedCaseAndTrailingJSON(t *testing.T) {
	for _, raw := range []string{
		`{"version":1,"egress":"scope","entries":[],"Entries":[],"pairs":[]}`,
		`{"version":1,"egress":"scope","entries":[],"pairs":[]} {}`,
	} {
		if _, err := DecodePolicy(base64.RawURLEncoding.EncodeToString([]byte(raw))); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestDNSChoice(t *testing.T) {
	scope := policyToken(t, "scope", []string{"10.0.0.0/8"}, [][]string{})
	if got, err := CheckDNSChoice(scope, "10.1.2.3"); err != nil || got != "scope" {
		t.Fatalf("%s %v", got, err)
	}
	internet := policyToken(t, "internet", []string{}, [][]string{})
	if got, err := CheckDNSChoice(internet, "9.9.9.9"); err != nil || got != "public" {
		t.Fatalf("%s %v", got, err)
	}
	for _, bad := range []string{"127.0.0.1", "192.168.1.1", "010.0.0.1"} {
		if _, err := CheckDNSChoice(internet, bad); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestParseLocalIPv4s(t *testing.T) {
	fib := "Local:\n  +-- 127.0.0.0/8\n     |-- 127.0.0.1\n        /32 host LOCAL\n  +-- 10.88.0.0/24\n     |-- 10.88.0.0\n        /24 host LOCAL\n"
	nets := ParseLocalIPv4s(fib)
	if !addrIn(netip.MustParseAddr("127.0.0.1"), nets) || !addrIn(netip.MustParseAddr("10.88.0.42"), nets) {
		t.Fatalf("bad nets: %v", nets)
	}
}

func TestValidation(t *testing.T) {
	for _, good := range []string{"app.test", "a-b.example.com"} {
		if !validHostname(good) {
			t.Fatal(good)
		}
	}
	for _, bad := range []string{"APP.test", "localhost", "10.20", "a..b.com", "-a.b"} {
		if validHostname(bad) {
			t.Fatal(bad)
		}
	}
	if _, ok := canonicalIPv4("10.1.2.3"); !ok {
		t.Fatal("canonical")
	}
	if _, ok := canonicalIPv4("010.1.2.3"); ok {
		t.Fatal("leading zero")
	}
	_ = strings.Builder{}
}
