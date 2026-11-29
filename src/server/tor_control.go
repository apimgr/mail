package server

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"

	torservice "github.com/apimgr/mail/src/tor"
)

type torControlRequest struct {
	Confirm bool   `json:"confirm"`
	Prefix  string `json:"prefix"`
	Workers int    `json:"workers"`
	Address string `json:"address"`
	Path    string `json:"path"`
}

// handleTorControl serves the loopback-only CLI channel; it is not a public API route.
func (s *Server) handleTorControl(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	address, parseErr := netip.ParseAddr(strings.Trim(peer, "[]"))
	if err != nil || parseErr != nil || !address.IsLoopback() {
		http.NotFound(w, r)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/server/tor/")
	if path == r.URL.Path {
		http.NotFound(w, r)
		return
	}
	if path == "status" && r.Method == http.MethodGet {
		if r.ContentLength > 0 {
			torControlValidation(w, "body", "This endpoint does not accept a request body")
			return
		}
		if s.torManager == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": torservice.Status{State: "disabled", Vanity: torservice.VanityStatus{State: "idle"}}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.torManager.MaintenanceStatus()})
		return
	}
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	if s.torManager == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SERVER_ERROR", "message": "Tor manager is unavailable"})
		return
	}
	request := torControlRequest{}
	if path != "validate" && path != "restart" && path != "vanity/stop" {
		if !strings.EqualFold(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]), "application/json") {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "Content-Type must be application/json"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "Invalid Tor control request"})
			return
		}
	} else if r.Body != nil {
		body, readErr := io.ReadAll(io.LimitReader(r.Body, 1))
		if readErr != nil || len(body) != 0 {
			torControlValidation(w, "body", "This endpoint does not accept a request body")
			return
		}
	}
	switch path {
	case "validate":
		errorsFound := s.torManager.Validate()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"valid": len(errorsFound) == 0, "errors": errorsFound}})
	case "restart":
		if err := s.torManager.Restart(); err != nil {
			torControlFailure(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"restarted": true, "onion_address": s.torManager.OnionAddress()}})
	case "regenerate":
		if !request.Confirm {
			torControlValidation(w, "confirm", "Confirmation is required")
			return
		}
		current := s.torManager.OnionAddress()
		address, previous, err := s.torManager.RegenerateAddress()
		if err != nil {
			torControlFailure(w, err)
			return
		}
		if previous == "" {
			previous = current
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"onion_address": address, "previous_address": previous}})
	case "vanity/start":
		status, err := s.torManager.StartVanity(request.Prefix, request.Workers)
		if err != nil {
			statusCode, errorCode := torControlErrorKind(err)
			failure := map[string]any{"ok": false, "error": errorCode, "message": err.Error()}
			if errorCode == "CONFLICT" {
				failure["details"] = map[string]any{"prefix": s.torManager.MaintenanceStatus().Vanity.Prefix}
			}
			writeJSON(w, statusCode, failure)
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": status})
	case "vanity/stop":
		stopped, candidates := s.torManager.StopVanity()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"stopped": stopped, "candidates": candidates}})
	case "vanity/apply":
		if !request.Confirm {
			torControlValidation(w, "confirm", "Confirmation is required")
			return
		}
		address, err := s.torManager.ApplyVanity(request.Address)
		if err != nil {
			statusCode, errorCode := torControlErrorKind(err)
			failure := map[string]any{"ok": false, "error": errorCode, "message": err.Error()}
			if errorCode == "CONFLICT" {
				failure["details"] = map[string]any{"candidates": s.torManager.MaintenanceStatus().Vanity.Candidates}
			}
			writeJSON(w, statusCode, failure)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"onion_address": address}})
	case "import-keys":
		if !request.Confirm {
			torControlValidation(w, "confirm", "Confirmation is required")
			return
		}
		if !filepath.IsAbs(request.Path) {
			torControlValidation(w, "path", "Path must be absolute")
			return
		}
		address, err := s.torManager.ImportKeys(request.Path)
		if err != nil {
			torControlFailure(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"onion_address": address}})
	default:
		http.NotFound(w, r)
	}
}

func torControlValidation(w http.ResponseWriter, field, message string) {
	writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": message, "field": field})
}

func torControlFailure(w http.ResponseWriter, err error) {
	status, code := torControlErrorKind(err)
	writeJSON(w, status, map[string]any{"ok": false, "error": code, "message": err.Error()})
}

func torControlErrorKind(err error) (int, string) {
	if errors.Is(err, torservice.ErrCandidateNotFound) {
		return http.StatusNotFound, "NOT_FOUND"
	}
	if errors.Is(err, torservice.ErrCandidateAmbiguous) || errors.Is(err, torservice.ErrConflict) {
		return http.StatusConflict, "CONFLICT"
	}
	if errors.Is(err, torservice.ErrValidation) {
		return http.StatusBadRequest, "VALIDATION_FAILED"
	}
	return http.StatusInternalServerError, "SERVER_ERROR"
}
