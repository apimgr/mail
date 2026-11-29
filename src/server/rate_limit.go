package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/mail/src/database"
)

type rateLimitBucket struct {
	count       int64
	previous    int64
	windowStart int64
	window      int64
}

type rateLimiter struct {
	mu          sync.Mutex
	buckets     map[string]rateLimitBucket
	nextSweepAt int64
}

const maxRateLimitBuckets = 100000

const authFailureResponseFloor = 100 * time.Millisecond

func newRateLimiter(records []database.RateLimitRecord) *rateLimiter {
	limiter := &rateLimiter{buckets: make(map[string]rateLimitBucket, len(records))}
	for _, record := range records {
		window, err := strconv.ParseInt(record.Key[strings.LastIndex(record.Key, ":")+1:], 10, 64)
		if err != nil || window < 1 {
			continue
		}
		limiter.buckets[record.Key] = rateLimitBucket{count: record.Count, previous: record.Previous, windowStart: record.WindowStart, window: window}
	}
	return limiter
}

func (l *rateLimiter) allow(key string, limit, window int, now time.Time) (bool, int) {
	if limit < 1 || window < 1 {
		return false, window
	}
	key = fmt.Sprintf("%s:%d", key, window)
	nowUnix := now.UTC().Unix()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepExpired(nowUnix)
	bucket, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= maxRateLimitBuckets {
			dropOldestRateLimitBucket(l.buckets)
		}
		bucket.windowStart = nowUnix
		bucket.window = int64(window)
	}
	elapsed := nowUnix - bucket.windowStart
	if elapsed < 0 {
		bucket.count = 0
		bucket.previous = 0
		bucket.windowStart = nowUnix
		elapsed = 0
	} else if elapsed >= int64(window) {
		if elapsed >= int64(window)*2 {
			bucket.previous = 0
		} else {
			bucket.previous = bucket.count
		}
		bucket.count = 0
		bucket.windowStart = nowUnix
		elapsed = 0
	}
	bucket.count++
	bucket.window = int64(window)
	l.buckets[key] = bucket
	effective := float64(bucket.count) + float64(bucket.previous)*(1-float64(elapsed)/float64(window))
	if effective <= float64(limit) {
		return true, 0
	}
	return false, rateLimitRetryAfter(bucket, int64(limit), int64(window), elapsed)
}

func (l *rateLimiter) isLimited(key string, limit, window int, now time.Time) (bool, int) {
	if limit < 1 || window < 1 {
		return true, window
	}
	key = fmt.Sprintf("%s:%d", key, window)
	nowUnix := now.UTC().Unix()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepExpired(nowUnix)
	bucket, ok := l.buckets[key]
	if !ok {
		return false, 0
	}
	elapsed := nowUnix - bucket.windowStart
	if elapsed < 0 {
		bucket.count = 0
		bucket.previous = 0
		bucket.windowStart = nowUnix
		elapsed = 0
	} else if elapsed >= int64(window) {
		if elapsed >= int64(window)*2 {
			bucket.previous = 0
		} else {
			bucket.previous = bucket.count
		}
		bucket.count = 0
		bucket.windowStart = nowUnix
		elapsed = 0
	}
	bucket.window = int64(window)
	l.buckets[key] = bucket
	effective := float64(bucket.count) + float64(bucket.previous)*(1-float64(elapsed)/float64(window))
	if effective < float64(limit) {
		return false, 0
	}
	return true, rateLimitRetryAfter(bucket, int64(limit), int64(window), elapsed)
}

func (l *rateLimiter) sweepExpired(nowUnix int64) {
	if nowUnix < l.nextSweepAt {
		return
	}
	for key, bucket := range l.buckets {
		if nowUnix-bucket.windowStart >= bucket.window*2 {
			delete(l.buckets, key)
		}
	}
	l.nextSweepAt = nowUnix + 60
}

func dropOldestRateLimitBucket(buckets map[string]rateLimitBucket) {
	var oldestKey string
	var oldestStart int64
	first := true
	for key, bucket := range buckets {
		if first || bucket.windowStart < oldestStart {
			oldestKey = key
			oldestStart = bucket.windowStart
			first = false
		}
	}
	if !first {
		delete(buckets, oldestKey)
	}
}

func rateLimitRetryAfter(bucket rateLimitBucket, limit, window, elapsed int64) int {
	if bucket.previous > 0 && bucket.count+1 <= limit {
		remainingPrevious := limit - bucket.count - 1
		targetElapsed := int64(math.Ceil(float64(window) * (1 - float64(remainingPrevious)/float64(bucket.previous))))
		wait := targetElapsed - elapsed
		if wait > 0 && wait < window-elapsed {
			return int(wait)
		}
	}
	wait := window - elapsed
	if bucket.count > 0 {
		extra := int64(math.Ceil(float64(window) * (1 - float64(limit-1)/float64(bucket.count))))
		if extra > 0 {
			wait += extra
		}
	}
	return max(1, int(wait))
}

func (l *rateLimiter) snapshot() []database.RateLimitRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	records := make([]database.RateLimitRecord, 0, len(l.buckets))
	for key, bucket := range l.buckets {
		records = append(records, database.RateLimitRecord{Key: key, Count: bucket.count, Previous: bucket.previous, WindowStart: bucket.windowStart})
	}
	return records
}

func (s *Server) enforceStrictRateLimit(w http.ResponseWriter, r *http.Request) bool {
	limit := s.cfg.Server.RateLimit.Strict
	requests, window := limit.Requests, limit.Window
	if requests < 1 {
		requests = 10
	}
	if window < 1 {
		window = 900
	}
	identity := s.rateLimitStrictIdentity(r)
	if identity == "ip:" {
		identity = "ip:unknown"
	}
	allowed, retryAfter := s.limiter.allow(s.rateLimitKey(identity, "strict"), requests, window, time.Now())
	if allowed {
		return true
	}
	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "RATE_LIMITED", "message": "Too many requests"})
	return false
}

func (s *Server) rateLimitStrictIdentity(r *http.Request) string {
	if identity, valid, err := s.ownerBearerIdentity(r); err == nil && valid && identity.OwnerID != "" {
		return "owner:" + identity.OwnerID
	}
	if identity, _, valid, err := s.ownerCookieIdentity(r); err == nil && valid && identity.OwnerID != "" {
		return "owner:" + identity.OwnerID
	}
	return s.rateLimitNetworkIdentity(r)
}

func (s *Server) authFailureLocked(w http.ResponseWriter, r *http.Request) bool {
	if s.limiter == nil || s.cfg == nil {
		return false
	}
	limit := s.cfg.Server.RateLimit.AuthFailures
	requests, window := limit.Requests, limit.Window
	if requests < 1 {
		requests = 5
	}
	if window < 1 {
		window = 900
	}
	key := s.rateLimitKey(s.rateLimitNetworkIdentity(r), "auth_failures")
	limited, retry := s.limiter.isLimited(key, requests, window, time.Now())
	if !limited {
		return false
	}
	writeRateLimitResponse(w, retry)
	return true
}

func (s *Server) recordAuthFailure(r *http.Request) {
	if s.limiter == nil || s.cfg == nil {
		return
	}
	limit := s.cfg.Server.RateLimit.AuthFailures
	requests, window := limit.Requests, limit.Window
	if requests < 1 {
		requests = 5
	}
	if window < 1 {
		window = 900
	}
	s.limiter.allow(s.rateLimitKey(s.rateLimitNetworkIdentity(r), "auth_failures"), requests, window, time.Now())
}

func (s *Server) writeInvalidCredentials(w http.ResponseWriter, r *http.Request, started time.Time, challenge string) {
	s.recordAuthFailure(r)
	if remaining := time.Until(started.Add(authFailureResponseFloor)); remaining > 0 {
		time.Sleep(remaining)
	}
	if challenge != "" {
		w.Header().Set("WWW-Authenticate", challenge)
	}
	writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "UNAUTHORIZED", "message": "Invalid credentials"})
}

func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAllowlisted(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		if s.limiter == nil || s.cfg == nil {
			next.ServeHTTP(w, r)
			return
		}
		s.detectRequestFlood(r, time.Now())
		identity := s.rateLimitIdentity(r)
		if identity == "" {
			identity = "ip:" + s.requestIP(r)
		}
		limit := s.cfg.Server.RateLimit.Read
		class := "read"
		if isHealthRateLimitedPath(r.URL.Path) {
			limit = s.cfg.Server.RateLimit.Health
			class = "health"
		} else if r.Method != http.MethodGet && r.Method != http.MethodHead {
			limit = s.cfg.Server.RateLimit.Write
			class = "write"
		}
		if limit.Requests < 1 || limit.Window < 1 {
			switch class {
			case "read", "health":
				limit.Requests, limit.Window = 120, 60
			default:
				limit.Requests, limit.Window = 10, 60
			}
		}
		if abused, retry := s.detectAPIAbuse(r, identity, class, limit.Requests, time.Now()); abused {
			writeRateLimitResponse(w, retry)
			return
		}
		if s.authFailureLocked(w, r) {
			return
		}
		burst := s.cfg.Server.RateLimit.GlobalBurst
		if burst < 1 {
			burst = 240
		}
		if allowed, retry := s.limiter.allow(s.rateLimitKey(identity, "global"), burst, 60, time.Now()); !allowed {
			writeRateLimitResponse(w, retry)
			return
		}
		if allowed, retry := s.limiter.allow(s.rateLimitKey(identity, class), limit.Requests, limit.Window, time.Now()); !allowed {
			writeRateLimitResponse(w, retry)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) detectAPIAbuse(r *http.Request, identity, class string, limit int, now time.Time) (bool, int) {
	if s == nil || s.cfg == nil || s.limiter == nil || !strings.HasPrefix(identity, "token:") || IsAllowlisted(r.Context()) {
		return false, 0
	}
	if limit < 1 {
		limit = 120
	}
	threshold := scaledRateLimit(limit, 10)
	allowed, retry := s.limiter.allow(s.rateLimitKey(identity, "api_abuse_"+class), threshold, 60, now)
	if allowed {
		return false, 0
	}
	if s.claimAPIAbuseAlert(identity, now) {
		tokenFingerprint := strings.TrimPrefix(identity, "token:")
		s.auditRequest(r, "abuse.api_abuse", "system", map[string]any{
			"token_fingerprint": tokenFingerprint, "endpoint_class": class,
		})
		s.sendAPIAbuseAlert(tokenFingerprint, s.requestIP(r), class)
	}
	return true, retry
}

func (s *Server) claimAPIAbuseAlert(identity string, now time.Time) bool {
	s.apiAbuseMu.Lock()
	defer s.apiAbuseMu.Unlock()
	if s.apiAbuseAlerts == nil {
		s.apiAbuseAlerts = make(map[string]int64)
	}
	nowUnix := now.UTC().Unix()
	if expiresAt, exists := s.apiAbuseAlerts[identity]; exists && expiresAt > nowUnix {
		return false
	}
	if len(s.apiAbuseAlerts) >= maxRateLimitBuckets {
		for token, expiresAt := range s.apiAbuseAlerts {
			if expiresAt <= nowUnix {
				delete(s.apiAbuseAlerts, token)
			}
		}
	}
	if len(s.apiAbuseAlerts) >= maxRateLimitBuckets {
		oldestToken := ""
		oldestExpiry := int64(^uint64(0) >> 1)
		for token, expiresAt := range s.apiAbuseAlerts {
			if expiresAt < oldestExpiry {
				oldestToken, oldestExpiry = token, expiresAt
			}
		}
		delete(s.apiAbuseAlerts, oldestToken)
	}
	s.apiAbuseAlerts[identity] = nowUnix + 60
	return true
}

func (s *Server) sendAPIAbuseAlert(tokenFingerprint, ip, class string) {
	if s == nil || s.cfg == nil || s.cfg.Server.Security.AbuseDetection.AutoAlert == nil || !*s.cfg.Server.Security.AbuseDetection.AutoAlert ||
		!s.cfg.Server.Notifications.Email.Events.SecurityAlert || s.mailer == nil || !s.mailer.Status().Enabled || strings.TrimSpace(s.cfg.Server.Contact.Admin.Email) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := s.mailer.Send(ctx, "security_alert", strings.TrimSpace(s.cfg.Server.Contact.Admin.Email), map[string]string{
		"event": "API abuse throttled", "ip": ip,
		"details": "Token fingerprint: " + tokenFingerprint + "; endpoint class: " + class + "; the configured abuse threshold was exceeded",
	}); err != nil {
		log.Printf("[WARN] Could not send API abuse security alert: %v", err)
	}
}

func scaledRateLimit(limit, multiplier int) int {
	maxInt := int(^uint(0) >> 1)
	if limit <= 0 || multiplier <= 0 {
		return 0
	}
	if limit > maxInt/multiplier {
		return maxInt
	}
	return limit * multiplier
}

func (s *Server) detectRequestFlood(r *http.Request, now time.Time) {
	if s == nil || s.cfg == nil || s.limiter == nil || s.cfg.Server.Security.AbuseDetection.AutoBlockIP == nil || !*s.cfg.Server.Security.AbuseDetection.AutoBlockIP {
		return
	}
	ip := s.clientIPAddress(r)
	if !ip.IsValid() || s.ipInEntries(ip, s.cfg.Server.Security.Allowlist) {
		return
	}
	policy := s.cfg.Server.Security.AbuseDetection.RequestFlood
	multiplier := policy.Multiplier
	if multiplier < 1 {
		multiplier = 10
	}
	window, err := time.ParseDuration(policy.Window)
	if err != nil || window <= 0 {
		window = time.Minute
	}
	windowSeconds := max(1, int(window.Seconds()))
	class := "read"
	limit := s.cfg.Server.RateLimit.Read.Requests
	if isHealthRateLimitedPath(r.URL.Path) {
		class, limit = "health", s.cfg.Server.RateLimit.Health.Requests
	} else if r.Method != http.MethodGet && r.Method != http.MethodHead {
		class, limit = "write", s.cfg.Server.RateLimit.Write.Requests
	}
	if limit < 1 {
		switch class {
		case "read", "health":
			limit = 120
		default:
			limit = 10
		}
	}
	floodLimit := scaledRateLimit(limit, multiplier)
	key := s.rateLimitKey("ip:"+ip.String(), "flood_"+class)
	classAllowed, _ := s.limiter.allow(key, floodLimit, windowSeconds, now)
	globalLimit := s.cfg.Server.RateLimit.GlobalBurst
	if globalLimit < 1 {
		globalLimit = 240
	}
	globalAllowed, _ := s.limiter.allow(s.rateLimitKey("ip:"+ip.String(), "flood_global"), scaledRateLimit(globalLimit, multiplier), windowSeconds, now)
	if !classAllowed || !globalAllowed {
		duration, parseErr := time.ParseDuration(policy.BlockDuration)
		if parseErr != nil || duration <= 0 {
			duration = time.Hour
		}
		if s.addTemporaryIPBlock(ip, "request flood", duration, now) {
			s.auditRequest(r, "abuse.request_flood", "system", map[string]any{
				"ip": ip.String(), "reason": "request flood", "duration": duration.String(),
			})
			s.sendRequestFloodAlert(ip.String(), duration)
		}
	}
}

func (s *Server) sendRequestFloodAlert(ip string, duration time.Duration) {
	if s == nil || s.cfg == nil || s.cfg.Server.Security.AbuseDetection.AutoAlert == nil || !*s.cfg.Server.Security.AbuseDetection.AutoAlert ||
		!s.cfg.Server.Notifications.Email.Events.SecurityAlert || s.mailer == nil || !s.mailer.Status().Enabled || strings.TrimSpace(s.cfg.Server.Contact.Admin.Email) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	err := s.mailer.Send(ctx, "security_alert", strings.TrimSpace(s.cfg.Server.Contact.Admin.Email), map[string]string{
		"event": "Request flood auto-blocked", "ip": ip, "details": "Temporary block duration: " + duration.String(),
	})
	if err != nil {
		log.Printf("[WARN] Could not send request flood security alert: %v", err)
	}
}

func (s *Server) rateLimitIdentity(r *http.Request) string {
	if s.isI2PRequest(r) {
		return "i2p:global"
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return s.rateLimitNetworkIdentity(r)
	}
	fields := strings.Fields(values[0])
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
		return s.rateLimitNetworkIdentity(r)
	}
	token := fields[1]
	digest := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(digest[:], s.operatorTokenHash[:]) == 1 {
		return "token:" + hex.EncodeToString(digest[:])
	}
	if !validOwnerToken(token) || s.db == nil || s.db.ServerDB == nil {
		return s.rateLimitNetworkIdentity(r)
	}
	identity, valid, err := s.db.ResolveOwnerToken(r.Context(), token[:12], hex.EncodeToString(digest[:]))
	if err != nil || !valid || identity.OwnerID == "" {
		return s.rateLimitNetworkIdentity(r)
	}
	return "token:" + hex.EncodeToString(digest[:])
}

func (s *Server) rateLimitKey(identity, class string) string {
	mac := hmac.New(sha256.New, s.rateLimitSecret)
	_, _ = mac.Write([]byte(identity))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(class))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) rateLimitNetworkIdentity(r *http.Request) string {
	if s.isI2PRequest(r) {
		return "i2p:global"
	}
	if s.isTorRequest(r) {
		if circuit := s.requestIP(r); strings.HasPrefix(circuit, "tor:") {
			return circuit
		}
		return "tor:unknown"
	}
	return "ip:" + s.requestIP(r)
}

func isHealthRateLimitedPath(path string) bool {
	switch path {
	case "/healthz", "/server/healthz", "/api/healthz", "/api/healthz.txt", "/api/v1/server/healthz", "/api/v1/server/healthz.txt":
		return true
	default:
		return false
	}
}

func writeRateLimitResponse(w http.ResponseWriter, retryAfter int) {
	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "RATE_LIMITED", "message": "Too many requests"})
}

func (s *Server) flushRateLimits() {
	if s.db == nil || s.db.ServerDB == nil || s.limiter == nil {
		return
	}
	if err := s.db.FlushRateLimits(context.Background(), s.limiter.snapshot(), time.Now()); err != nil {
		log.Printf("[WARN] Failed to flush rate-limit counters: %v", err)
	}
}
