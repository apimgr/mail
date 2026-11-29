package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestTorMaintenanceArgumentsBuildConfirmedRequests(t *testing.T) {
	var body map[string]any
	if code := parseTorMaintenanceArgs("regenerate", []string{"--yes"}, &body); code != 0 {
		t.Fatalf("parse regenerate returned %d", code)
	}
	if body["confirm"] != true {
		t.Fatalf("regenerate request = %#v", body)
	}
	if code := parseTorMaintenanceArgs("vanity/start", []string{"--prefix", "mail", "--workers", "2"}, &body); code != 0 {
		t.Fatalf("parse vanity start returned %d", code)
	}
	if body["prefix"] != "mail" || body["workers"] != 2 {
		t.Fatalf("vanity start request = %#v", body)
	}
	keyPath := filepath.Join(t.TempDir(), "keys")
	if code := parseTorMaintenanceArgs("import-keys", []string{keyPath, "--yes"}, &body); code != 0 {
		t.Fatalf("parse import keys returned %d", code)
	}
	if body["path"] != keyPath || body["confirm"] != true {
		t.Fatalf("import keys request = %#v", body)
	}
}

func TestTorMaintenanceRejectsUnknownAndIncompleteCommands(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want int
	}{
		{name: "help", args: []string{"--help"}, want: 0},
		{name: "unknown", args: []string{"invalid"}, want: 2},
		{name: "vanity without action", args: []string{"vanity"}, want: 2},
		{name: "status falls back to local state", args: []string{"status"}, want: 0},
		{name: "validation falls back to local config", args: []string{"validate"}, want: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := handleTorMaintenance(test.args); got != test.want {
				t.Fatalf("handleTorMaintenance(%q) = %d, want %d", test.args, got, test.want)
			}
		})
	}
}

func TestQueryTorControlUsesLocalAPI(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/server/healthz" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"healthy"}`))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/server/tor/status" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"data":{"state":"running"}}`))
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/server/tor/vanity/start" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Tor control request = %s %s (%s)", r.Method, r.URL.Path, r.Header.Get("Content-Type"))
		}
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request["prefix"] != "mail" {
			t.Errorf("Tor control request body = %#v, err=%v", request, err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"state":"running"}}`))
	}))
	defer server.Close()
	previous := cliOptions
	t.Cleanup(func() { cliOptions = previous })
	_, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cliOptions = serverOptions{address: "127.0.0.1", port: mustPort(t, portText)}
	response, err := queryTorControl(context.Background(), http.MethodPost, "/server/tor/vanity/start", map[string]any{"prefix": "mail"})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(string(response.Body), `"state":"running"`) {
		t.Fatalf("Tor control response = %#v", response)
	}
	if code := handleTorMaintenance([]string{"status"}); code != 0 {
		t.Fatalf("successful Tor status command returned %d", code)
	}
}

func mustPort(t *testing.T, value string) int {
	t.Helper()
	port, err := strconv.Atoi(value)
	if err != nil {
		t.Fatal(err)
	}
	return port
}
