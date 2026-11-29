package server

import (
	"net/http/httptest"
	"testing"

	"github.com/apimgr/mail/src/config"
)

func TestResolveClientIPTrustGateAndRightToLeftWalk(t *testing.T) {
	server := New(&config.Config{}, nil)
	tests := []struct {
		name   string
		peer   string
		header string
		value  string
		want   string
	}{
		{name: "untrusted peer ignores spoofed chain", peer: "203.0.113.50:4000", header: "X-Forwarded-For", value: "198.51.100.1", want: "203.0.113.50"},
		{name: "walks past trusted proxy hops", peer: "127.0.0.1:4000", header: "X-Forwarded-For", value: "198.51.100.10, 10.0.0.2", want: "198.51.100.10"},
		{name: "invalid hop stops at nearest valid proxy", peer: "127.0.0.1:4000", header: "X-Forwarded-For", value: "unknown, 192.168.1.20", want: "192.168.1.20"},
		{name: "normalizes mapped IPv4", peer: "127.0.0.1:4000", header: "X-Forwarded-For", value: "::ffff:192.0.2.5", want: "192.0.2.5"},
		{name: "parses RFC 7239 quoted IPv6", peer: "127.0.0.1:4000", header: "Forwarded", value: `for="[2001:DB8::1]:443"`, want: "2001:db8::1"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest("GET", "/", nil)
			request.RemoteAddr = test.peer
			request.Header.Set(test.header, test.value)
			if got := server.requestIP(request); got != test.want {
				t.Fatalf("requestIP() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestResolveClientIPPinnedHeader(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.TrustedProxies.ClientIPHeader = "CF-Connecting-IP"
	server := New(cfg, nil)
	request := httptest.NewRequest("GET", "/", nil)
	request.RemoteAddr = "127.0.0.1:4000"
	request.Header.Set("X-Forwarded-For", "198.51.100.10")
	request.Header.Set("CF-Connecting-IP", "[2001:db8::2]:443")
	if got := server.requestIP(request); got != "2001:db8::2" {
		t.Fatalf("pinned client IP = %q", got)
	}
}

func TestNormalizeClientIPRejectsInvalidAndRemovesZone(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
		valid bool
	}{
		{input: "fe80::1%eth0", want: "fe80::1", valid: true},
		{input: "192.0.2.10:8080", want: "192.0.2.10", valid: true},
		{input: "_hidden", valid: false},
		{input: "not-an-ip", valid: false},
	} {
		got, ok := normalizeClientIP(test.input)
		if ok != test.valid || ok && got.String() != test.want {
			t.Errorf("normalizeClientIP(%q) = %q, %t; want %q, %t", test.input, got, ok, test.want, test.valid)
		}
	}
}
