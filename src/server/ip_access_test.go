package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/mail/src/config"
	"github.com/apimgr/mail/src/database"
)

func TestAllowlistBypassesRateLimitAndBlockEnforcement(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Security.Allowlist = []config.IPAccessEntry{{CIDR: "192.0.2.10"}}
	cfg.Server.Security.BlockedIPs = []config.IPAccessEntry{{CIDR: "192.0.2.0/24"}}
	server := New(cfg, nil)
	server.temporaryIPBlocks["192.0.2.10"] = database.IPBlockRecord{IP: "192.0.2.10", ExpiresAt: time.Now().Add(time.Hour).Unix()}
	handler := server.allowlistMiddleware(server.ipBlockMiddleware(server.rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsAllowlisted(r.Context()) {
			t.Error("allowlist middleware did not set context")
		}
		w.WriteHeader(http.StatusNoContent)
	}))))
	for range 3 {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.RemoteAddr = "192.0.2.10:1234"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want %d", response.Code, http.StatusNoContent)
		}
	}
}

func TestBlockedIPCIDRAndTemporaryBlockAreEnforced(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Security.BlockedIPs = []config.IPAccessEntry{{CIDR: "2001:db8::/48"}}
	server := New(cfg, nil)
	server.temporaryIPBlocks["192.0.2.20"] = database.IPBlockRecord{IP: "192.0.2.20", ExpiresAt: time.Now().Add(time.Hour).Unix()}
	for _, peer := range []string{"[2001:db8::5]:1234", "192.0.2.20:1234"} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.RemoteAddr = peer
		server.ipBlockMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("blocked IP reached downstream handler") })).ServeHTTP(response, request)
		if response.Code != http.StatusForbidden {
			t.Fatalf("peer %q status = %d, want %d", peer, response.Code, http.StatusForbidden)
		}
	}
}

func TestAllowlistNeverChangesAuthenticationDecision(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Security.Allowlist = []config.IPAccessEntry{{CIDR: "192.0.2.10"}}
	server := New(cfg, nil)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "192.0.2.10:1234"
	var allowed bool
	server.allowlistMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { allowed = IsAllowlisted(r.Context()) })).ServeHTTP(httptest.NewRecorder(), request)
	if !allowed {
		t.Fatal("expected trusted address to be marked allowlisted")
	}
	if valid, _ := server.hasValidBearerToken(request); valid {
		t.Fatal("allowlisted address must not authenticate without credentials")
	}
}

func TestRequestFloodPersistsAuditEventAndTemporaryBlock(t *testing.T) {
	cfg := &config.Config{}
	cfg.Database.Driver = "sqlite"
	cfg.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.Security.AbuseDetection.AutoBlockIP = boolPointer(true)
	cfg.Server.Security.AbuseDetection.RequestFlood.Multiplier = 10
	cfg.Server.Security.AbuseDetection.RequestFlood.Window = "60s"
	cfg.Server.Security.AbuseDetection.RequestFlood.BlockDuration = "1h"
	cfg.Server.RateLimit.Read.Requests = 1
	cfg.Server.RateLimit.Read.Window = 60
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("initialize database schema: %v", err)
	}
	server := New(cfg, db)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "192.0.2.21:1234"
	for range 11 {
		server.detectRequestFlood(request, time.Now())
	}
	var category, action, actor string
	if err := db.ServerReadDB.QueryRowContext(context.Background(), `SELECT category, action, actor_type FROM audit_log WHERE category = 'abuse' AND action = 'request_flood'`).Scan(&category, &action, &actor); err != nil {
		t.Fatalf("read request-flood audit event: %v", err)
	}
	if category != "abuse" || action != "request_flood" || actor != "system" {
		t.Fatalf("audit event = %s/%s actor=%s", category, action, actor)
	}
	var count int
	if err := db.ServerReadDB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM ip_blocks WHERE ip = ? AND expires_at > ?`, "192.0.2.21", time.Now().Unix()).Scan(&count); err != nil || count != 1 {
		t.Fatalf("active IP block count = %d (err=%v), want 1", count, err)
	}
}

func boolPointer(value bool) *bool { return &value }
