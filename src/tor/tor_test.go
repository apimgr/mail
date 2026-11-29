package tor

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/mail/src/config"
	"github.com/apimgr/mail/src/paths"
	"github.com/cretz/bine/control"
)

func TestRenderConfigUsesIsolatedControlAndHiddenServicePorts(t *testing.T) {
	cfg := config.DefaultTorConfig()
	got := renderConfig(cfg, "/tmp/mail tor/data", "/tmp/mail tor/site", 64001)
	for _, want := range []string{
		"ControlPort 127.0.0.1:auto",
		"PidFile \"/tmp/mail tor/data/tor.pid\"",
		"ControlPortWriteToFile \"/tmp/mail tor/data/control_port\"",
		"SocksPort 0",
		"ExitRelay 0",
		"ExitPolicy reject *:*",
		"ORPort 0",
		"DirPort 0",
		"PublishServerDescriptor 0",
		"HiddenServiceDir \"/tmp/mail tor/site\"",
		"HiddenServiceVersion 3",
		"HiddenServicePort 80 127.0.0.1:64001",
		"HiddenServiceExportCircuitID haproxy",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("generated torrc missing %q", want)
		}
	}
	if strings.Contains(got, "9050") || strings.Contains(got, "9051") {
		t.Fatalf("generated torrc contains a forbidden default port: %s", got)
	}

	cfg.UseNetwork = true
	got = renderConfig(cfg, "/tmp/data", "/tmp/site", 64002)
	if !strings.Contains(got, "SocksPort 127.0.0.1:auto") || !strings.Contains(got, "SocksPolicy accept 127.0.0.1") {
		t.Fatalf("outbound SOCKS listener is not loopback restricted: %s", got)
	}
}

func TestHasBinaryUsesConfiguredTorExecutable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not expose Unix executable permission bits")
	}
	binary := filepath.Join(t.TempDir(), "tor")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	manager := New(config.TorConfig{Binary: binary}, nil, nil)
	if !manager.HasBinary() {
		t.Fatal("configured executable was not detected")
	}
	manager = New(config.TorConfig{Binary: filepath.Join(t.TempDir(), "missing")}, nil, nil)
	if manager.HasBinary() {
		t.Fatal("missing configured executable was detected")
	}
}

func TestRestartContextHonorsCancellation(t *testing.T) {
	manager := New(config.TorConfig{}, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := manager.RestartContext(ctx); err != context.Canceled {
		t.Fatalf("RestartContext() error = %v, want context.Canceled", err)
	}
}

func TestEnforcePrivateFixesExistingModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows uses inherited profile ACLs")
	}
	dir := filepath.Join(t.TempDir(), "tor-data")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := enforcePrivate(dir, 0o700); err != nil {
		t.Fatalf("enforcePrivate directory: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode = %v; want 0700", info.Mode().Perm())
	}
	file := filepath.Join(dir, "tor.log")
	if err := os.WriteFile(file, []byte("log"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := enforcePrivate(file, 0o600); err != nil {
		t.Fatalf("enforcePrivate file: %v", err)
	}
	info, err = os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %v; want 0600", info.Mode().Perm())
	}
}

func TestResolveBinaryRequiresExecutableFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tor")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveBinary(path); err != nil || got != path {
		t.Fatalf("resolveBinary(%q) = %q, %v", path, got, err)
	}
	if _, err := resolveBinary(dir); err == nil {
		t.Fatal("resolveBinary accepted a directory")
	}
	if _, err := resolveBinary(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("resolveBinary accepted a missing executable")
	}
}

func TestWaitControlPortToleratesPartialFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "control_port")
	if err := os.WriteFile(file, []byte("PORT=127.0.0.1:"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		time.Sleep(25 * time.Millisecond)
		_ = os.WriteFile(file, []byte("PORT=127.0.0.1:12345\n"), 0o600)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, err := waitControlPort(ctx, &exec.Cmd{}, done, file)
	if err != nil || got != "127.0.0.1:12345" {
		t.Fatalf("waitControlPort() = %q, %v", got, err)
	}
}

func TestWaitControlPortRejectsNonLoopbackAndZeroPort(t *testing.T) {
	for _, value := range []string{"PORT=0.0.0.0:12345\n", "PORT=127.0.0.1:0\n", "PORT=127.0.0.1:65536\n"} {
		file := filepath.Join(t.TempDir(), "control_port")
		if err := os.WriteFile(file, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		_, err := waitControlPort(ctx, &exec.Cmd{}, make(chan struct{}), file)
		cancel()
		if err == nil {
			t.Errorf("waitControlPort accepted %q", value)
		}
	}
}

func TestWaitHostnamePollsForValidV3Address(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hostname")
	address := strings.Repeat("a", 56) + ".onion\n"
	go func() {
		time.Sleep(25 * time.Millisecond)
		_ = os.WriteFile(file, []byte(address), 0o600)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, err := waitHostname(ctx, file)
	if err != nil || got != strings.TrimSpace(address) {
		t.Fatalf("waitHostname() = %q, %v", got, err)
	}
}

func TestCircuitListenerUsesLowCircuitIDBits(t *testing.T) {
	address := net.ParseIP("fc00::1234:5678")
	if got := circuitID(address); got != 0x12345678 {
		t.Fatalf("circuit id = %08x, want 12345678", got)
	}
}

func TestWaitControlPortReturnsWhenTorExits(t *testing.T) {
	done := make(chan struct{})
	close(done)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := waitControlPort(ctx, &exec.Cmd{}, done, filepath.Join(t.TempDir(), "control_port")); err == nil {
		t.Fatal("waitControlPort succeeded after the Tor process exited")
	}
}

func TestWaitHostnameRejectsInvalidAddressUntilDeadline(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hostname")
	if err := os.WriteFile(file, []byte("not-an-onion.onion\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := waitHostname(ctx, file); err == nil {
		t.Fatal("waitHostname accepted an invalid onion address")
	}
}

func TestWaitDescriptorHandlesUploadedFailedAndClosedEvents(t *testing.T) {
	events := make(chan control.Event, 2)
	events <- &control.HSDescEvent{Action: "FAILED", Raw: "HS_DESC FAILED REASON=UPLOAD"}
	events <- &control.HSDescEvent{Action: "UPLOADED"}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := waitDescriptor(ctx, events); err != nil {
		t.Fatalf("waitDescriptor() = %v", err)
	}
	closed := make(chan control.Event)
	close(closed)
	if err := waitDescriptor(ctx, closed); err == nil {
		t.Fatal("waitDescriptor succeeded after its event stream closed")
	}
}

func TestManagerStatusHidesAddressUnlessExposed(t *testing.T) {
	manager := &Manager{cfg: config.TorConfig{}, status: Status{Enabled: true, Running: true, State: "healthy", Address: "example.onion"}}
	if status := manager.Status(); status.Address != "" || status.State != "healthy" {
		t.Fatalf("hidden Tor status = %#v", status)
	}
	manager.cfg.Expose = true
	if status := manager.Status(); status.Address != "example.onion" {
		t.Fatalf("exposed Tor status = %#v", status)
	}
	if address := manager.OnionAddress(); address != "" {
		t.Fatalf("OnionAddress without a running service = %q", address)
	}
	if err := (*Manager)(nil).Close(); err != nil {
		t.Fatalf("closing a nil manager = %v", err)
	}
	if status := (*Manager)(nil).Status(); status.State != "disabled" {
		t.Fatalf("nil manager status = %#v", status)
	}
}

func TestManagerPublishesAddressBeforeServiceBecomesHealthy(t *testing.T) {
	manager := New(config.DefaultTorConfig(), nil, nil)
	address := strings.Repeat("b", 56) + ".onion"
	manager.setAddress(address)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if got := manager.WaitOnionAddress(ctx); got != address {
		t.Fatalf("WaitOnionAddress() = %q, want %q", got, address)
	}
	if status := manager.Status(); status.State != "disabled" || status.Address != "" {
		t.Fatalf("early address changed public health status: %#v", status)
	}
}

func TestManagerMissingBinaryIsDisabledWithoutFailingServer(t *testing.T) {
	manager := New(config.TorConfig{Binary: filepath.Join(t.TempDir(), "missing-tor")}, &paths.Paths{Config: t.TempDir(), Data: t.TempDir()}, http.NotFoundHandler())
	manager.Start()
	defer func() { _ = manager.Close() }()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if status := manager.Status(); status.State == "disabled" {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("missing Tor binary status = %#v", manager.Status())
}
