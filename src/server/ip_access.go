package server

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/apimgr/mail/src/config"
	"github.com/apimgr/mail/src/database"
)

type allowlistedContextKey struct{}

// IsAllowlisted reports whether the normalized client address matched the configured trusted-IP allowlist.
func IsAllowlisted(ctx context.Context) bool {
	allowed, _ := ctx.Value(allowlistedContextKey{}).(bool)
	return allowed
}

func (s *Server) clientIPAddress(r *http.Request) netip.Addr {
	if s == nil {
		return netip.Addr{}
	}
	return s.resolveClientIP(r).Unmap()
}

func configPrefix(entry string) (netip.Prefix, bool) {
	entry = strings.TrimSpace(entry)
	if prefix, err := netip.ParsePrefix(entry); err == nil {
		return prefix.Masked(), true
	}
	address, err := netip.ParseAddr(entry)
	if err != nil {
		return netip.Prefix{}, false
	}
	address = address.Unmap()
	return netip.PrefixFrom(address, address.BitLen()), true
}

func (s *Server) ipInEntries(ip netip.Addr, entries []config.IPAccessEntry) bool {
	if !ip.IsValid() {
		return false
	}
	for _, entry := range entries {
		if prefix, ok := configPrefix(entry.CIDR); ok && prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) allowlistMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg != nil && s.ipInEntries(s.clientIPAddress(r), s.cfg.Server.Security.Allowlist) {
			s.releaseTemporaryIPBlock(s.clientIPAddress(r))
			r = r.WithContext(context.WithValue(r.Context(), allowlistedContextKey{}, true))
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) releaseTemporaryIPBlock(ip netip.Addr) {
	if !ip.IsValid() {
		return
	}
	key := ip.Unmap().String()
	s.ipBlocksMu.RLock()
	_, exists := s.temporaryIPBlocks[key]
	s.ipBlocksMu.RUnlock()
	if exists && s.db != nil && s.db.ServerDB != nil {
		if err := s.db.DeleteIPBlock(context.Background(), key); err != nil {
			slog.Warn("could not remove allowlisted temporary IP block from database", "error", err)
			return
		}
	}
	s.ipBlocksMu.Lock()
	delete(s.temporaryIPBlocks, key)
	s.ipBlocksMu.Unlock()
}

func (s *Server) ipBlockMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAllowlisted(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		ip := s.clientIPAddress(r)
		if !ip.IsValid() {
			next.ServeHTTP(w, r)
			return
		}
		if s.cfg != nil && s.ipInEntries(ip, s.cfg.Server.Security.BlockedIPs) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "FORBIDDEN", "message": "Access denied"})
			return
		}
		s.ipBlocksMu.RLock()
		block, blocked := s.temporaryIPBlocks[ip.String()]
		s.ipBlocksMu.RUnlock()
		if blocked && time.Now().Unix() < block.ExpiresAt {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "FORBIDDEN", "message": "Access denied"})
			return
		}
		if blocked {
			s.ipBlocksMu.Lock()
			delete(s.temporaryIPBlocks, ip.String())
			s.ipBlocksMu.Unlock()
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) addTemporaryIPBlock(ip netip.Addr, reason string, duration time.Duration, now time.Time) bool {
	if !ip.IsValid() || duration <= 0 || s == nil {
		return false
	}
	ip = ip.Unmap()
	if s.cfg != nil && s.ipInEntries(ip, s.cfg.Server.Security.Allowlist) {
		return false
	}
	if s.cfg != nil && s.ipInEntries(ip, s.cfg.Server.Security.BlockedIPs) {
		return false
	}
	block := database.IPBlockRecord{IP: ip.String(), Reason: reason, BlockedAt: now.UTC().Unix(), ExpiresAt: now.UTC().Add(duration).Unix(), OffenseCount: 1, AutoBlocked: true}
	s.ipBlocksMu.Lock()
	for blockedIP, previous := range s.temporaryIPBlocks {
		if now.UTC().Unix() >= previous.ExpiresAt {
			delete(s.temporaryIPBlocks, blockedIP)
		}
	}
	_, alreadyBlocked := s.temporaryIPBlocks[block.IP]
	if previous, ok := s.temporaryIPBlocks[block.IP]; ok {
		block.OffenseCount = previous.OffenseCount + 1
	}
	s.temporaryIPBlocks[block.IP] = block
	s.ipBlocksMu.Unlock()
	if s.db != nil && s.db.ServerDB != nil {
		if err := s.db.PutIPBlock(context.Background(), block); err != nil {
			slog.Warn("could not persist temporary IP block", "error", err)
		}
	}
	return !alreadyBlocked
}
