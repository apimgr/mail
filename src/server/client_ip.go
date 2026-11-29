package server

import (
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

const maxClientIPProxyHops = 32

var autoClientIPHeaders = []string{"X-Forwarded-For", "Forwarded", "CF-Connecting-IP", "True-Client-IP", "X-Real-IP", "X-Client-IP"}

func (s *Server) resolveClientIP(r *http.Request) netip.Addr {
	peer := remotePeerAddress(r.RemoteAddr).Unmap()
	if !peer.IsValid() || !s.isTrustedProxyAddress(peer) {
		return peer
	}
	header := "auto"
	if s.cfg != nil && strings.TrimSpace(s.cfg.Server.TrustedProxies.ClientIPHeader) != "" {
		header = s.cfg.Server.TrustedProxies.ClientIPHeader
	}
	headers := []string{header}
	if strings.EqualFold(header, "auto") {
		headers = autoClientIPHeaders
	}
	for _, name := range headers {
		values := r.Header.Values(name)
		if len(values) == 0 {
			continue
		}
		var hops []string
		switch {
		case strings.EqualFold(name, "X-Forwarded-For"):
			hops = splitHeaderValues(values, ',')
		case strings.EqualFold(name, "Forwarded"):
			hops = forwardedForValues(values)
		default:
			candidate, ok := normalizeClientIP(values[len(values)-1])
			if ok {
				return candidate
			}
			continue
		}
		if address, ok := s.walkClientIPHops(peer, hops); ok {
			return address
		}
	}
	return peer
}

func (s *Server) walkClientIPHops(peer netip.Addr, hops []string) (netip.Addr, bool) {
	if len(hops) > maxClientIPProxyHops {
		hops = hops[len(hops)-maxClientIPProxyHops:]
	}
	nearest := peer
	validSeen := false
	for i := len(hops) - 1; i >= 0; i-- {
		address, ok := normalizeClientIP(hops[i])
		if !ok {
			if !validSeen {
				return netip.Addr{}, false
			}
			return nearest, true
		}
		validSeen = true
		nearest = address
		if !s.isTrustedProxyAddress(address) {
			return address, true
		}
	}
	if len(hops) == 0 {
		return netip.Addr{}, false
	}
	return nearest, true
}

func normalizeClientIP(value string) (netip.Addr, bool) {
	value = strings.TrimSpace(value)
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		value = strings.Trim(value[1:len(value)-1], " ")
	}
	if strings.EqualFold(value, "unknown") || strings.HasPrefix(value, "_") || value == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	} else if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
	} else if strings.Count(value, ":") == 1 {
		if host, port, err := net.SplitHostPort(value); err == nil {
			if _, parseErr := strconv.Atoi(port); parseErr == nil {
				value = host
			}
		}
	}
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return netip.Addr{}, false
	}
	if address.Zone() != "" {
		address = address.WithZone("")
	}
	return address.Unmap(), true
}

func splitHeaderValues(values []string, delimiter rune) []string {
	var parts []string
	for _, value := range values {
		parts = append(parts, splitQuoted(value, delimiter)...)
	}
	return parts
}

func forwardedForValues(values []string) []string {
	var hops []string
	for _, value := range splitHeaderValues(values, ',') {
		for _, parameter := range splitQuoted(value, ';') {
			name, raw, ok := strings.Cut(strings.TrimSpace(parameter), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(name), "for") {
				continue
			}
			raw = strings.TrimSpace(raw)
			if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
				raw = strings.Trim(raw[1:len(raw)-1], " ")
			}
			hops = append(hops, raw)
		}
	}
	return hops
}

func splitQuoted(value string, delimiter rune) []string {
	var parts []string
	start := 0
	quoted := false
	escaped := false
	for index, character := range value {
		if escaped {
			escaped = false
			continue
		}
		if character == '\\' && quoted {
			escaped = true
			continue
		}
		if character == '"' {
			quoted = !quoted
			continue
		}
		if character == delimiter && !quoted {
			parts = append(parts, strings.TrimSpace(value[start:index]))
			start = index + 1
		}
	}
	parts = append(parts, strings.TrimSpace(value[start:]))
	return parts
}
