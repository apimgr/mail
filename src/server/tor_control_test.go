package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/mail/src/config"
	"github.com/apimgr/mail/src/paths"
	torservice "github.com/apimgr/mail/src/tor"
)

func TestTorControlRequiresLoopbackAndHidesMethodMismatch(t *testing.T) {
	appPaths := &paths.Paths{Config: t.TempDir(), Data: t.TempDir(), Log: t.TempDir()}
	server := &Server{torManager: torservice.New(config.DefaultTorConfig(), appPaths, nil)}
	defer func() { _ = server.torManager.Close() }()
	for _, test := range []struct {
		name       string
		remoteAddr string
		method     string
		wantStatus int
	}{
		{name: "remote peer", remoteAddr: "192.0.2.1:4000", method: http.MethodGet, wantStatus: http.StatusNotFound},
		{name: "method mismatch", remoteAddr: "127.0.0.1:4000", method: http.MethodPut, wantStatus: http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, "/server/tor/status", nil)
			request.RemoteAddr = test.remoteAddr
			response := httptest.NewRecorder()
			server.handleTorControl(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d", response.Code, test.wantStatus)
			}
		})
	}
}

func TestTorControlRejectsUnknownFieldsAndMissingConfirmation(t *testing.T) {
	appPaths := &paths.Paths{Config: t.TempDir(), Data: t.TempDir(), Log: t.TempDir()}
	server := &Server{torManager: torservice.New(config.DefaultTorConfig(), appPaths, nil)}
	defer func() { _ = server.torManager.Close() }()
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "unknown field", body: `{"confirm":true,"extra":true}`},
		{name: "missing confirmation", body: `{"confirm":false}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/server/tor/regenerate", strings.NewReader(test.body))
			request.RemoteAddr = "[::1]:4000"
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			server.handleTorControl(response, request)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d; body: %s", response.Code, http.StatusBadRequest, response.Body.String())
			}
		})
	}
}

func TestCSRFExemptsLoopbackTorControlChannelForHandlerGate(t *testing.T) {
	server := &Server{}
	called := false
	handler := server.csrfMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	request := httptest.NewRequest(http.MethodPost, "/server/tor/restart", strings.NewReader(""))
	request.RemoteAddr = "127.0.0.1:4000"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !called {
		t.Fatal("loopback Tor control request was blocked by CSRF middleware")
	}
}
