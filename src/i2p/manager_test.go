package i2p

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/mail/src/config"
	"github.com/apimgr/mail/src/paths"
)

var reaperTestDataDir = flag.String("datadir", "", "I2P reaper test process data directory")

func TestI2PReaperHelperProcess(t *testing.T) {
	if os.Getenv("I2P_REAPER_HELPER") != "1" {
		return
	}
	if *reaperTestDataDir == "" {
		os.Exit(2)
	}
	if err := os.WriteFile(os.Getenv("I2P_REAPER_READY"), []byte("ready"), 0o600); err != nil {
		os.Exit(3)
	}
	for {
		time.Sleep(time.Second)
	}
}

func TestReapStaleI2PDStopsOnlyMatchingProcess(t *testing.T) {
	dataDir := t.TempDir()
	readyPath := filepath.Join(dataDir, "ready")
	pidPath := filepath.Join(dataDir, "i2pd.pid")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(executable, "-test.run=^TestI2PReaperHelperProcess$", "--datadir", dataDir)
	child.Env = append(os.Environ(), "I2P_REAPER_HELPER=1", "I2P_REAPER_READY="+readyPath)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(readyPath); err != nil {
		t.Fatal("reaper test process did not become ready")
	}
	if err := os.WriteFile(pidPath, []byte(fmt.Sprint(child.Process.Pid)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reapStaleI2PD(pidPath, executable, dataDir); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err == nil {
		t.Fatal("matching stale i2pd process exited without a termination signal")
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("stale PID file remains, stat error = %v", err)
	}
}

func TestReapStaleI2PDRemovesInvalidAndUnrelatedPIDFiles(t *testing.T) {
	pidPath := filepath.Join(t.TempDir(), "i2pd.pid")
	if err := os.WriteFile(pidPath, []byte("not-a-pid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reapStaleI2PD(pidPath, "i2pd", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("invalid PID file remains, stat error = %v", err)
	}
	if err := os.WriteFile(pidPath, []byte(fmt.Sprint(os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reapStaleI2PD(pidPath, mustExecutable(t), t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("unrelated PID file remains, stat error = %v", err)
	}
}

func mustExecutable(t *testing.T) string {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return executable
}

func TestDisabledI2PDoesNotAllocateResources(t *testing.T) {
	root := t.TempDir()
	appPaths := &paths.Paths{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"), Log: filepath.Join(root, "logs")}
	manager := New(config.I2PConfig{}, appPaths, http.NotFoundHandler())
	status, err := manager.open()
	if !errors.Is(err, ErrI2PDisabled) || status.State != "disabled" || status.Provider != "none" {
		t.Fatalf("disabled open() = (%+v, %v), want disabled no-op", status, err)
	}
	for _, path := range []string{filepath.Join(appPaths.Config, "i2p"), filepath.Join(appPaths.Data, "i2p"), appPaths.Log} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("disabled I2P created %q: %v", path, err)
		}
	}
}

func TestCreateSessionUsesBareDestinationAndConfiguredOptions(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()
	priv := i2pBase64.EncodeToString(make([]byte, 400))
	command := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(server).ReadString('\n')
		command <- strings.TrimSpace(line)
		_, _ = server.Write([]byte("SESSION STATUS RESULT=OK\n"))
	}()
	manager := &Manager{cfg: config.I2PConfig{BootstrapTimeout: 1, InboundLength: 2, OutboundLength: 4, InboundQuantity: 3, OutboundQuantity: 5}}
	if err := manager.createSession(client, "site-42", priv); err != nil {
		t.Fatal(err)
	}
	line := <-command
	for _, part := range []string{"SESSION CREATE STYLE=STREAM ID=site-42", "DESTINATION=" + priv, "i2cp.leaseSetEncType=4", "inbound.length=2", "outbound.length=4", "inbound.quantity=3", "outbound.quantity=5"} {
		if !strings.Contains(line, part) {
			t.Errorf("SESSION CREATE command missing %q", part)
		}
	}
	if strings.Contains(line, "PRIV=") {
		t.Fatalf("SESSION CREATE included a labelled private key")
	}
}

func TestCreateSessionRedactsRejectedKey(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()
	secret := i2pBase64.EncodeToString(make([]byte, 400))
	go func() {
		_, _ = bufio.NewReader(server).ReadString('\n')
		_, _ = server.Write([]byte("SESSION STATUS RESULT=INVALID_KEY MESSAGE=secret\n"))
	}()
	manager := &Manager{cfg: config.I2PConfig{BootstrapTimeout: 1}}
	err := manager.createSession(client, "site-42", secret)
	if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "INVALID_KEY") {
		t.Fatalf("unsafe SESSION CREATE error: %v", err)
	}
}

func TestSAMHelloRejectsUnsupportedVersion(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()
	go func() {
		_, _ = bufio.NewReader(server).ReadString('\n')
		_, _ = server.Write([]byte("HELLO REPLY RESULT=NOVERSION\n"))
	}()
	if err := samHello(client, time.Second); err == nil || !strings.Contains(err.Error(), "SAM 3.1") {
		t.Fatalf("SAM HELLO error = %v", err)
	}
}

func TestI2PStatusExposureAndAddressWait(t *testing.T) {
	manager := New(config.I2PConfig{Enabled: true}, nil, nil)
	manager.setAddress("example.b32.i2p")
	manager.setStatus(Status{Enabled: true, Running: true, State: "running", Address: "example.b32.i2p", Provider: "sam"})
	if got := manager.Status(); got.Address != "" {
		t.Fatalf("hidden address leaked while expose is false: %q", got.Address)
	}
	manager.cfg.Expose = true
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if got := manager.WaitAddress(ctx); got != "example.b32.i2p" {
		t.Fatalf("WaitAddress() = %q", got)
	}
	if got := manager.Status(); got.State != "running" || got.Provider != "sam" || got.Address != "example.b32.i2p" {
		t.Fatalf("unexpected exposed status: %+v", got)
	}
	_ = manager.Close()
}

func TestWaitAddressUnblocksWhenAddressAppears(t *testing.T) {
	manager := New(config.I2PConfig{Enabled: true}, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() {
		time.Sleep(time.Millisecond)
		manager.setAddress("later.b32.i2p")
	}()
	if got := manager.WaitAddress(ctx); got != "later.b32.i2p" {
		t.Fatalf("WaitAddress() = %q after address appeared", got)
	}
	_ = manager.Close()
}

func TestStripI2PHeadersRemovesOnlyI2PHeaders(t *testing.T) {
	var got http.Header
	handler := stripI2PHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "http://example.b32.i2p/", nil)
	request.Header.Set("X-I2P-Peer", "spoofed")
	request.Header.Set("X-Request-ID", "request-1")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || got.Get("X-I2P-Peer") != "" || got.Get("X-Request-ID") != "request-1" {
		t.Fatalf("unexpected forwarded request: status=%d headers=%v", response.Code, got)
	}
}

func TestSafeSAMResultNeverReturnsUnknownReplyText(t *testing.T) {
	for _, test := range []struct{ reply, want string }{
		{"SESSION STATUS RESULT=DUPLICATED_ID", "DUPLICATED_ID"},
		{"SESSION STATUS RESULT=INVALID_KEY", "INVALID_KEY"},
		{"SESSION STATUS RESULT=OTHER PRIV=secret", "SAM error"},
	} {
		if got := safeSAMResult(test.reply); got != test.want {
			t.Errorf("safeSAMResult(%q) = %q, want %q", test.reply, got, test.want)
		}
	}
}

func TestManagerNilAndCancelledAddressWait(t *testing.T) {
	var manager *Manager
	manager.Start()
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	if status := manager.Status(); status.State != "disabled" || status.Provider != "none" {
		t.Fatalf("nil manager status = %+v", status)
	}
	if manager.Address() != "" || manager.WaitAddress(context.Background()) != "" {
		t.Fatal("nil manager returned an address")
	}
	manager = New(config.I2PConfig{Enabled: true}, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := manager.WaitAddress(ctx); got != "" {
		t.Fatalf("cancelled WaitAddress() = %q", got)
	}
	_ = manager.Close()
}

func TestResolveI2PBinaryAcceptsConfiguredExecutable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "i2pd")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	resolved, err := resolveI2PBinary(path)
	if err != nil || resolved != path {
		t.Fatalf("resolveI2PBinary() = %q, %v", resolved, err)
	}
}

func TestManagerContinuesWithoutProviderAndCreatesNoRuntimeFiles(t *testing.T) {
	root := t.TempDir()
	appPaths := &paths.Paths{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"), Log: filepath.Join(root, "logs")}
	manager := New(config.I2PConfig{Enabled: true, Binary: filepath.Join(root, "missing-i2pd"), SAMAddress: "127.0.0.1:1"}, appPaths, http.NotFoundHandler())
	status, err := manager.open()
	if !errors.Is(err, errNoProvider) || status.Provider != "none" {
		t.Fatalf("open() = (%+v, %v), want no provider", status, err)
	}
	if _, err := os.Stat(filepath.Join(appPaths.Data, "i2p")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("provider resolution created the I2P data directory: %v", err)
	}
	manager.Start()
	defer func() { _ = manager.Close() }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if got := manager.Status(); got.State == "no_provider" {
			if got.Enabled || got.Running || got.Provider != "none" {
				t.Fatalf("unexpected no-provider status: %+v", got)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("manager did not settle without a provider: %+v", manager.Status())
}

func TestManagerConfigChangesCanEnableAndDisableI2P(t *testing.T) {
	root := t.TempDir()
	appPaths := &paths.Paths{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"), Log: filepath.Join(root, "logs")}
	manager := New(config.I2PConfig{}, appPaths, http.NotFoundHandler())
	manager.Start()
	defer func() { _ = manager.Close() }()
	manager.UpdateConfig(config.I2PConfig{Enabled: true, Binary: filepath.Join(root, "missing-i2pd"), SAMAddress: "127.0.0.1:1"})
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if manager.Status().State == "no_provider" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if status := manager.Status(); status.State != "no_provider" {
		t.Fatalf("enabled manager without a provider status = %+v", status)
	}
	manager.UpdateConfig(config.I2PConfig{})
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if manager.Status().State == "disabled" {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("disabled manager status = %+v", manager.Status())
}

func TestOldSAMBridgeIsTreatedAsNoProvider(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = bufio.NewReader(conn).ReadString('\n')
		_, _ = conn.Write([]byte("HELLO REPLY RESULT=NOVERSION\n"))
	}()
	root := t.TempDir()
	appPaths := &paths.Paths{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data")}
	manager := New(config.I2PConfig{Enabled: true, Binary: filepath.Join(root, "missing-i2pd"), SAMAddress: listener.Addr().String()}, appPaths, http.NotFoundHandler())
	status, err := manager.open()
	if !errors.Is(err, errNoProvider) || status.Provider != "none" {
		t.Fatalf("old SAM open() = (%+v, %v), want no provider", status, err)
	}
	if _, err := os.Stat(filepath.Join(appPaths.Data, "i2p")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old SAM created I2P data before provider validation: %v", err)
	}
}

func TestLoadOrCreateKeyPreservesCorruptFileWithoutRegenerating(t *testing.T) {
	root := t.TempDir()
	keyPath := filepath.Join(root, "data", "i2p", "site", "site-keys.dat")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	const corrupt = "persisted-corrupt-key"
	if err := os.WriteFile(keyPath, []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}
	manager := &Manager{paths: &paths.Paths{Data: filepath.Join(root, "data")}}
	if _, err := manager.loadOrCreateKey(nil); err == nil || !strings.Contains(err.Error(), keyPath) {
		t.Fatalf("corrupt key error = %v, want path-bearing error", err)
	}
	stored, err := os.ReadFile(keyPath)
	if err != nil || string(stored) != corrupt {
		t.Fatalf("corrupt key was modified: %q, %v", stored, err)
	}
}

func TestLoadOrCreateKeyRejectsNewlineAndRepairsPermissions(t *testing.T) {
	root := t.TempDir()
	keyPath := filepath.Join(root, "data", "i2p", "site", "site-keys.dat")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 400)
	binary.BigEndian.PutUint16(key[385:387], 4)
	priv := i2pBase64.EncodeToString(key)
	if err := os.WriteFile(keyPath, []byte(priv+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager := &Manager{paths: &paths.Paths{Data: filepath.Join(root, "data")}}
	if _, err := manager.loadOrCreateKey(nil); err == nil || !strings.Contains(err.Error(), "without a newline") {
		t.Fatalf("newline-terminated key error = %v, want strict one-line validation", err)
	}
	if err := os.WriteFile(keyPath, []byte(priv), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := manager.loadOrCreateKey(nil)
	if err != nil || got != priv {
		t.Fatalf("load valid key = (%q, %v)", got, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("key mode = %v; want 0600", info.Mode().Perm())
		}
	}
}

func TestPrepareDirectoriesEnforcesModesAndEmptiesTunnelDirectory(t *testing.T) {
	root := t.TempDir()
	appPaths := &paths.Paths{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data")}
	tunnelDir := filepath.Join(appPaths.Config, "i2p", "tunnels.d")
	if err := os.MkdirAll(tunnelDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tunnelDir, "stale.conf"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager := &Manager{paths: appPaths}
	if err := manager.prepareDirectories(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(tunnelDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("tunnels.d entries=%v err=%v", entries, err)
	}
	if runtime.GOOS != "windows" {
		for _, dir := range []string{filepath.Join(appPaths.Data, "i2p"), filepath.Join(appPaths.Data, "i2p", "site"), filepath.Join(appPaths.Config, "i2p"), tunnelDir} {
			info, err := os.Stat(dir)
			if err != nil {
				t.Errorf("directory %q stat failed: %v", dir, err)
				continue
			}
			if info.Mode().Perm() != 0o700 {
				t.Errorf("directory %q mode=%o, want 700", dir, info.Mode().Perm())
			}
		}
	}
}

func TestWritePrivateFileWritesRequestedModeAndContents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private.dat")
	if err := writePrivateFile(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private file mode = %o, want 600", info.Mode().Perm())
	}
	contents, err := os.ReadFile(path)
	if err != nil || string(contents) != "secret" {
		t.Fatalf("private file contents = %q, err=%v", contents, err)
	}
}

func TestManagerOpensModelBSessionWithSeparateSilentForwardSocket(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	root := t.TempDir()
	appPaths := &paths.Paths{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"), Log: filepath.Join(root, "logs")}
	key := make([]byte, 400)
	binary.BigEndian.PutUint16(key[385:387], 4)
	priv := i2pBase64.EncodeToString(key)
	keyPath := filepath.Join(appPaths.Data, "i2p", "site", "site-keys.dat")
	type commandRecord struct {
		line       string
		remoteAddr string
	}
	commands := make(chan commandRecord, 32)
	var mu sync.Mutex
	keyExistedBeforeSession := false
	sessionAttempts := 0
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				scanner := bufio.NewScanner(conn)
				for scanner.Scan() {
					line := scanner.Text()
					commands <- commandRecord{line: line, remoteAddr: conn.RemoteAddr().String()}
					var reply string
					switch {
					case strings.HasPrefix(line, "HELLO "):
						reply = "HELLO REPLY RESULT=OK VERSION=3.3\n"
					case strings.HasPrefix(line, "DEST GENERATE "):
						reply = "DEST REPLY RESULT=OK PUB=public PRIV=" + priv + "\n"
					case strings.HasPrefix(line, "SESSION CREATE "):
						data, readErr := os.ReadFile(keyPath)
						mu.Lock()
						keyExistedBeforeSession = readErr == nil && string(data) == priv
						sessionAttempts++
						attempt := sessionAttempts
						mu.Unlock()
						if attempt == 1 {
							reply = "SESSION STATUS RESULT=DUPLICATED_ID\n"
						} else {
							reply = "SESSION STATUS RESULT=OK\n"
						}
					case strings.HasPrefix(line, "STREAM FORWARD "):
						reply = "STREAM STATUS RESULT=OK\n"
					}
					if reply != "" {
						if _, writeErr := conn.Write([]byte(reply)); writeErr != nil {
							return
						}
					}
				}
			}(conn)
		}
	}()
	manager := New(config.I2PConfig{Enabled: true, Binary: filepath.Join(root, "missing-i2pd"), SAMAddress: listener.Addr().String(), BootstrapTimeout: 2, InboundLength: 3, OutboundLength: 3, InboundQuantity: 5, OutboundQuantity: 5}, appPaths, http.NotFoundHandler())
	status, err := manager.open()
	if err != nil {
		t.Fatalf("open Model B: %v", err)
	}
	defer manager.closeResources()
	if status.State != "running" || status.Provider != "sam" || status.Address == "" {
		t.Fatalf("unexpected opened status: %+v", status)
	}
	var session, forward commandRecord
	var sessionLines []string
	deadline := time.After(time.Second)
	for session.line == "" || forward.line == "" {
		select {
		case record := <-commands:
			if strings.HasPrefix(record.line, "SESSION CREATE ") {
				session = record
				sessionLines = append(sessionLines, record.line)
			}
			if strings.HasPrefix(record.line, "STREAM FORWARD ") {
				forward = record
			}
		case <-deadline:
			t.Fatal("timed out waiting for SAM session and forward commands")
		}
	}
	if len(sessionLines) != 2 || !strings.Contains(sessionLines[0], "ID=site-") || !strings.Contains(sessionLines[1], "-retry") {
		t.Fatalf("DUPLICATED_ID retry commands = %q", sessionLines)
	}
	if session.remoteAddr == forward.remoteAddr {
		t.Fatalf("control and forward commands used the same SAM socket: %q", session.remoteAddr)
	}
	if !strings.Contains(forward.line, "SILENT=true") || !strings.Contains(forward.line, "-retry") {
		t.Fatalf("forward command omitted SILENT=true: %q", forward.line)
	}
	mu.Lock()
	keySavedBeforeSession := keyExistedBeforeSession
	mu.Unlock()
	if !keySavedBeforeSession {
		t.Fatal("destination key was not persisted before SESSION CREATE")
	}
	stored, err := os.ReadFile(keyPath)
	if err != nil || string(stored) != priv {
		t.Fatalf("persisted key = %q, err=%v", stored, err)
	}
	fields := strings.Fields(forward.line)
	var backendPort string
	for _, field := range fields {
		if strings.HasPrefix(field, "PORT=") {
			backendPort = strings.TrimPrefix(field, "PORT=")
		}
	}
	port, err := strconv.Atoi(backendPort)
	if err != nil || port < 1 {
		t.Fatalf("forward backend port %q is invalid: %v", backendPort, err)
	}
	backend, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		t.Fatalf("dial loopback backend: %v", err)
	}
	_, _ = fmt.Fprint(backend, "GET / HTTP/1.1\r\nHost: alias.i2p\r\nConnection: close\r\n\r\n")
	_ = backend.SetReadDeadline(time.Now().Add(time.Second))
	response, err := bufio.NewReader(backend).ReadString('\n')
	_ = backend.Close()
	if err != nil || !strings.HasPrefix(response, "HTTP/1.1 404") {
		t.Fatalf("loopback backend did not receive a plain HTTP request: %q, %v", response, err)
	}
	firstAddress := status.Address
	manager.closeResources()
	status, err = manager.open()
	if err != nil {
		t.Fatalf("reopen Model B with persisted key: %v", err)
	}
	if status.Address != firstAddress {
		t.Fatalf("persisted key address changed from %q to %q", firstAddress, status.Address)
	}
	secondForwardSeen := false
	secondGenerateSeen := false
	deadline = time.After(time.Second)
	for !secondForwardSeen {
		select {
		case record := <-commands:
			if strings.HasPrefix(record.line, "DEST GENERATE ") {
				secondGenerateSeen = true
			}
			if strings.HasPrefix(record.line, "STREAM FORWARD ") {
				secondForwardSeen = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for second STREAM FORWARD")
		}
	}
	if secondGenerateSeen {
		t.Fatal("second startup regenerated the persisted destination key")
	}
}
