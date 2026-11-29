package server

import (
	"net/http"
	"strings"
	"time"
)

func (s *Server) handleAuthCheck(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	if !s.enforceStrictRateLimit(w, r) || s.authFailureLocked(w, r) {
		return
	}
	valid, err := s.hasValidBearerToken(r)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SERVICE_UNAVAILABLE", "message": "Token validation is unavailable"})
		return
	}
	if !valid {
		s.writeInvalidCredentials(w, r, started, `Bearer error="invalid_token"`)
		return
	}
	fields := strings.Fields(r.Header.Get("Authorization"))
	kind := "owner"
	if len(fields) == 2 && strings.HasPrefix(fields[1], "adm_") {
		kind = "operator"
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"kind": kind})
}
