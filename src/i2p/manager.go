package i2p

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/mail/src/config"
	"github.com/apimgr/mail/src/paths"
)

type Status struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Address  string `json:"address,omitempty"`
	Provider string `json:"provider"`
}

type Manager struct {
	cfg          config.I2PConfig
	paths        *paths.Paths
	handler      http.Handler
	ctx          context.Context
	cancel       context.CancelFunc
	mu           sync.RWMutex
	status       Status
	address      string
	addressReady chan struct{}
	addressOnce  sync.Once
	loopStarted  bool
	restart      chan struct{}
	backend      net.Listener
	web          *http.Server
	control      net.Conn
	forward      net.Conn
	command      *exec.Cmd
	childDone    chan struct{}
	samAddress   string
	probeCancel  context.CancelFunc
}

func New(cfg config.I2PConfig, appPaths *paths.Paths, handler http.Handler) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	state := "disabled"
	if cfg.Enabled {
		state = "starting"
	}
	return &Manager{cfg: cfg, paths: appPaths, handler: handler, ctx: ctx, cancel: cancel, addressReady: make(chan struct{}), status: Status{Enabled: cfg.Enabled, State: state, Provider: "none"}, restart: make(chan struct{}, 1)}
}

func (m *Manager) Start() {
	if m == nil || m.paths == nil || m.handler == nil {
		return
	}
	m.startLoop()
}

func (m *Manager) startLoop() bool {
	m.mu.Lock()
	started := m.loopStarted
	if !started {
		m.loopStarted = true
	}
	m.mu.Unlock()
	if !started {
		go m.run()
	}
	return started
}

func (m *Manager) run() {
	backoff := 5 * time.Second
	for m.ctx.Err() == nil {
		cfg := m.configSnapshot()
		if !cfg.Enabled {
			m.setStatus(Status{State: "disabled", Provider: "none"})
			select {
			case <-m.ctx.Done():
				return
			case <-m.restart:
				continue
			}
		}
		status, err := m.openConfig(cfg)
		if err != nil {
			m.closeResources()
			if errors.Is(err, errNoProvider) {
				m.setStatus(Status{Enabled: false, State: "no_provider", Provider: "none"})
				log.Printf("[INFO] I2P provider unavailable; eepsite disabled")
				select {
				case <-m.ctx.Done():
					return
				case <-m.restart:
					continue
				}
			}
			if strings.Contains(err.Error(), "INVALID_KEY") || strings.Contains(err.Error(), "invalid I2P destination key") {
				log.Printf("[WARN] I2P destination key is invalid; operator intervention is required")
				m.setStatus(Status{Enabled: true, State: "error", Provider: status.Provider})
				select {
				case <-m.ctx.Done():
					return
				case <-m.restart:
					continue
				}
			}
			log.Printf("[WARN] I2P eepsite unavailable: %v", err)
			m.setStatus(Status{Enabled: true, State: "error", Provider: status.Provider})
			wait := backoff
			if strings.Contains(err.Error(), "DUPLICATED_DEST") {
				wait = 60 * time.Second
			}
			select {
			case <-m.ctx.Done():
				return
			case <-time.After(wait):
			}
			if backoff < 300*time.Second {
				backoff *= 2
				if backoff > 300*time.Second {
					backoff = 300 * time.Second
				}
			}
			continue
		}
		backoff = 5 * time.Second
		m.setStatus(status)
		var probeLost <-chan struct{}
		if status.Provider == "sam" {
			probeCtx, stopProbe := context.WithCancel(m.ctx)
			m.mu.Lock()
			m.probeCancel = stopProbe
			probeAddress := m.samAddress
			m.mu.Unlock()
			probeLost = m.monitorSAM(probeCtx, probeAddress)
		}
		select {
		case <-m.ctx.Done():
			m.closeResources()
			return
		case <-m.restart:
			m.closeResources()
			continue
		case <-m.controlClosed():
			m.setStatus(Status{Enabled: true, State: "error", Provider: status.Provider})
		case <-m.forwardClosed():
			m.setStatus(Status{Enabled: true, State: "error", Provider: status.Provider})
		case <-m.childExited():
			m.setStatus(Status{Enabled: true, State: "error", Provider: status.Provider})
		case <-probeLost:
			m.setStatus(Status{Enabled: true, State: "error", Provider: status.Provider})
		}
		m.closeResources()
		select {
		case <-m.ctx.Done():
			return
		case <-m.restart:
			continue
		case <-time.After(backoff):
		}
	}
}

func (m *Manager) configSnapshot() config.I2PConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

// UpdateConfig replaces I2P settings and restarts the managed eepsite.
func (m *Manager) UpdateConfig(cfg config.I2PConfig) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.cfg = cfg
	m.mu.Unlock()
	if m.paths == nil || m.handler == nil {
		return
	}
	if m.startLoop() {
		select {
		case m.restart <- struct{}{}:
		default:
		}
	}
}

// Restart retries provider startup with the current settings.
func (m *Manager) Restart() {
	if m == nil || m.paths == nil || m.handler == nil {
		return
	}
	if m.startLoop() {
		select {
		case m.restart <- struct{}{}:
		default:
		}
	}
}

// ErrI2PDisabled means I2P is disabled by configuration, so startup is a normal no-op.
var (
	ErrI2PDisabled = errors.New("i2p disabled (opt-in)")
	errNoProvider  = errors.New("no I2P provider")
)

func (m *Manager) open() (Status, error) {
	return m.openConfig(m.configSnapshot())
}

func (m *Manager) openConfig(cfg config.I2PConfig) (Status, error) {
	status := Status{Enabled: cfg.Enabled, State: "starting", Provider: "none"}
	if !cfg.Enabled {
		return Status{State: "disabled", Provider: "none"}, ErrI2PDisabled
	}
	samAddress, provider, binary := m.resolveProviderConfig(cfg)
	status.Provider = provider
	if provider == "none" {
		return status, errNoProvider
	}
	if err := m.prepareDirectories(); err != nil {
		return status, err
	}
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return status, fmt.Errorf("I2P backend listener: %w", err)
	}
	web := &http.Server{Handler: stripI2PHeaders(m.handler), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = web.Serve(backend) }()
	m.mu.Lock()
	m.backend, m.web = backend, web
	m.mu.Unlock()
	backendPort := backend.Addr().(*net.TCPAddr).Port
	if provider == "i2pd" {
		address, err := m.startI2PD(binary)
		if err != nil {
			return status, err
		}
		samAddress = address
	}
	m.mu.Lock()
	m.samAddress = samAddress
	m.mu.Unlock()
	m.setStatus(Status{Enabled: true, State: "starting", Provider: provider})
	control, err := m.connectSAM(samAddress)
	if err != nil {
		return status, fmt.Errorf("SAM HELLO: %w", err)
	}
	priv, err := m.loadOrCreateKeyConfig(control, cfg.SignatureType)
	if err != nil {
		_ = control.Close()
		return status, err
	}
	address, err := destinationAddress(priv)
	if err != nil {
		_ = control.Close()
		return status, fmt.Errorf("invalid destination key %s: %w", m.keyPath(), err)
	}
	if err := writeAtomicFile(filepath.Join(m.paths.Data, "i2p", "site", "hostname"), []byte(address), 0o644); err != nil {
		_ = control.Close()
		return status, err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(m.paths.Data, "i2p", "site", "hostname"), 0o644); err != nil {
			_ = control.Close()
			return status, fmt.Errorf("secure public I2P hostname: %w", err)
		}
	}
	m.setAddress(address)
	m.setStatus(Status{Enabled: true, State: "building", Provider: provider})
	id := fmt.Sprintf("site-%d", os.Getpid())
	sessionErr := m.createSessionConfig(control, cfg, id, priv)
	if sessionErr != nil && strings.Contains(sessionErr.Error(), "DUPLICATED_ID") {
		id += "-retry"
		sessionErr = m.createSessionConfig(control, cfg, id, priv)
	}
	if sessionErr != nil {
		_ = control.Close()
		return status, sessionErr
	}
	forward, err := m.connectSAM(samAddress)
	if err == nil {
		command := fmt.Sprintf("STREAM FORWARD ID=%s PORT=%d HOST=127.0.0.1 SILENT=true", id, backendPort)
		var reply string
		reply, err = samExchange(forward, command, 10*time.Second)
		if err == nil && !strings.Contains(reply, "RESULT=OK") {
			err = errors.New("STREAM FORWARD rejected")
		}
	}
	if err != nil {
		if forward != nil {
			_ = forward.Close()
		}
		_ = control.Close()
		return status, fmt.Errorf("STREAM FORWARD: %w", err)
	}
	m.mu.Lock()
	m.control, m.forward, m.address = control, forward, address
	m.mu.Unlock()
	return Status{Enabled: true, Running: true, State: "running", Address: address, Provider: provider}, nil
}

func (m *Manager) prepareDirectories() error {
	for _, dir := range []string{filepath.Join(m.paths.Data, "i2p"), filepath.Join(m.paths.Data, "i2p", "site"), filepath.Join(m.paths.Config, "i2p"), filepath.Join(m.paths.Config, "i2p", "tunnels.d")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := enforcePrivate(dir, 0o700); err != nil {
			return err
		}
	}
	return emptyDirectory(filepath.Join(m.paths.Config, "i2p", "tunnels.d"))
}

func emptyDirectory(path string) error {
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(path, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) keyPath() string {
	return filepath.Join(m.paths.Data, "i2p", "site", "site-keys.dat")
}

func (m *Manager) resolveProviderConfig(cfg config.I2PConfig) (samAddress, provider, binary string) {
	if path, err := resolveI2PBinary(cfg.Binary); err == nil {
		return "", "i2pd", path
	}
	conn, err := net.DialTimeout("tcp", cfg.SAMAddress, 5*time.Second)
	if err != nil {
		return "", "none", ""
	}
	if err := samHello(conn, 5*time.Second); err != nil {
		_ = conn.Close()
		return "", "none", ""
	}
	_ = conn.Close()
	return cfg.SAMAddress, "sam", ""
}

func resolveI2PBinary(configured string) (string, error) {
	candidates := []string{configured}
	switch runtime.GOOS {
	case "linux":
		candidates = append(candidates, "/usr/bin/i2pd", "/usr/sbin/i2pd", "/usr/local/bin/i2pd")
	case "darwin":
		candidates = append(candidates, "/usr/local/bin/i2pd", "/opt/homebrew/bin/i2pd")
	default:
		candidates = append(candidates, "/usr/local/bin/i2pd")
	}
	candidates = append(candidates, "i2pd")
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		path, err := exec.LookPath(candidate)
		if err != nil {
			continue
		}
		info, err := os.Stat(path)
		if err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return path, nil
		}
	}
	return "", errNoProvider
}

func (m *Manager) startI2PD(binary string) (string, error) {
	configDir, dataDir := filepath.Join(m.paths.Config, "i2p"), filepath.Join(m.paths.Data, "i2p")
	pidPath := filepath.Join(dataDir, "i2pd.pid")
	if err := reapStaleI2PD(pidPath, binary, dataDir); err != nil {
		return "", fmt.Errorf("reap previous i2pd process: %w", err)
	}
	certsDir, err := findI2PCertificates()
	if err != nil {
		return "", err
	}
	portListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	port := portListener.Addr().(*net.TCPAddr).Port
	_ = portListener.Close()
	tunconf := filepath.Join(configDir, "tunnels.conf")
	if err := writePrivateFile(tunconf, nil); err != nil {
		return "", err
	}
	logPath := filepath.Join(m.paths.Log, "i2pd.log")
	if err := os.MkdirAll(m.paths.Log, 0o700); err != nil {
		return "", fmt.Errorf("create i2pd log directory: %w", err)
	}
	conf := fmt.Sprintf("daemon = false\nipv4 = true\nipv6 = false\nnotransit = true\nfloodfill = false\nlog = file\nlogfile = %s\nloglevel = warn\ncertsdir = %s\n[http]\nenabled = false\n[httpproxy]\nenabled = false\n[socksproxy]\nenabled = false\n[sam]\nenabled = true\naddress = 127.0.0.1\nport = %d\n[bob]\nenabled = false\n[i2cp]\nenabled = false\n[i2pcontrol]\nenabled = false\n[upnp]\nenabled = false\n", logPath, certsDir, port)
	confPath := filepath.Join(configDir, "i2pd.conf")
	if err := writePrivateFile(confPath, []byte(conf)); err != nil {
		return "", err
	}
	tunnelsDir := filepath.Join(configDir, "tunnels.d")
	cmd := exec.Command(binary, "--conf", confPath, "--tunconf", tunconf, "--tunnelsdir", tunnelsDir, "--datadir", dataDir, "--pidfile", filepath.Join(dataDir, "i2pd.pid"))
	setParentDeathSignal(cmd)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	if err := enforcePrivate(logPath, 0o600); err != nil {
		_ = logFile.Close()
		return "", err
	}
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return "", fmt.Errorf("start i2pd: %w", err)
	}
	done := make(chan struct{})
	m.mu.Lock()
	m.command, m.childDone = cmd, done
	m.mu.Unlock()
	go func() { _ = cmd.Wait(); _ = logFile.Close(); close(done) }()
	address := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-m.ctx.Done():
			return "", m.ctx.Err()
		case <-done:
			return "", errors.New("i2pd exited during startup; check its log and data directory permissions")
		default:
		}
		conn, err := m.connectSAM(address)
		if err == nil {
			_ = conn.Close()
			return address, nil
		}
		select {
		case <-m.ctx.Done():
			return "", m.ctx.Err()
		case <-done:
			return "", errors.New("i2pd exited during startup; check its log and data directory permissions")
		case <-time.After(250 * time.Millisecond):
		}
	}
	return "", fmt.Errorf("i2pd SAM port did not become ready; see %s", logPath)
}

func findI2PCertificates() (string, error) {
	for _, candidate := range []string{"/usr/share/i2pd/certificates", "/var/lib/i2pd/certificates", "/usr/local/share/i2pd/certificates"} {
		info, err := os.Stat(candidate)
		if err == nil && info.IsDir() {
			return candidate, nil
		}
	}
	return "", errors.New("i2pd reseed certificates are unavailable")
}

func writePrivateFile(path string, data []byte) error {
	if err := writeAtomicFile(path, data, 0o600); err != nil {
		return err
	}
	return enforcePrivate(path, 0o600)
}

func enforcePrivate(path string, mode os.FileMode) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm() != mode {
		if err := os.Chmod(path, mode); err != nil && (!errors.Is(err, os.ErrPermission) || info.Mode().Perm()&0o077 != 0) {
			return fmt.Errorf("chmod %s: %w", path, err)
		}
	}
	if info.IsDir() {
		probe, err := os.CreateTemp(path, ".i2p-probe-*")
		if err != nil {
			return fmt.Errorf("%s is not writable by the server: %w", path, err)
		}
		name := probe.Name()
		if err := probe.Close(); err != nil {
			_ = os.Remove(name)
			return err
		}
		return os.Remove(name)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("%s is not usable by the server: %w", path, err)
	}
	return f.Close()
}

func writeAtomicFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".i2p-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

func (m *Manager) connectSAM(address string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(m.ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	if err := samHello(conn, 10*time.Second); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (m *Manager) loadOrCreateKey(conn net.Conn) (string, error) {
	return m.loadOrCreateKeyConfig(conn, m.configSnapshot().SignatureType)
}

func (m *Manager) loadOrCreateKeyConfig(conn net.Conn, signatureType int) (string, error) {
	path := m.keyPath()
	data, err := os.ReadFile(path)
	if err == nil {
		priv := string(data)
		if strings.ContainsAny(priv, "\r\n") {
			return "", fmt.Errorf("invalid I2P destination key %s: expected one line without a newline", path)
		}
		if _, err := destinationBytes(priv); err != nil {
			return "", fmt.Errorf("invalid I2P destination key %s: %w", path, err)
		}
		if err := enforcePrivate(path, 0o600); err != nil {
			return "", fmt.Errorf("secure I2P destination key %s: %w", path, err)
		}
		return priv, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	line, err := samExchange(conn, fmt.Sprintf("DEST GENERATE SIGNATURE_TYPE=%d", signatureType), 10*time.Second)
	if err != nil {
		return "", fmt.Errorf("DEST GENERATE: %w", err)
	}
	priv, err := parsePrivateDestination(line)
	if err != nil {
		return "", err
	}
	if err := writePrivateFile(path, []byte(priv)); err != nil {
		return "", err
	}
	return priv, nil
}

func (m *Manager) createSession(conn net.Conn, id, priv string) error {
	return m.createSessionConfig(conn, m.configSnapshot(), id, priv)
}

func (m *Manager) createSessionConfig(conn net.Conn, cfg config.I2PConfig, id, priv string) error {
	cmd := fmt.Sprintf("SESSION CREATE STYLE=STREAM ID=%s DESTINATION=%s i2cp.leaseSetEncType=4 inbound.length=%d outbound.length=%d inbound.quantity=%d outbound.quantity=%d", id, priv, cfg.InboundLength, cfg.OutboundLength, cfg.InboundQuantity, cfg.OutboundQuantity)
	line, err := samExchange(conn, cmd, time.Duration(cfg.BootstrapTimeout)*time.Second)
	if err != nil {
		return fmt.Errorf("SESSION CREATE: %w", err)
	}
	if !strings.Contains(line, "RESULT=OK") {
		return fmt.Errorf("SESSION CREATE rejected: %s", safeSAMResult(line))
	}
	return nil
}

func safeSAMResult(line string) string {
	for _, result := range []string{"DUPLICATED_ID", "DUPLICATED_DEST", "INVALID_KEY", "I2P_ERROR"} {
		if strings.Contains(line, result) {
			return result
		}
	}
	return "SAM error"
}

func (m *Manager) controlClosed() <-chan struct{} { return monitorSocket(m.control) }
func (m *Manager) forwardClosed() <-chan struct{} { return monitorSocket(m.forward) }
func monitorSocket(conn net.Conn) <-chan struct{} {
	closed := make(chan struct{})
	go func() { var one [1]byte; _, _ = conn.Read(one[:]); close(closed) }()
	return closed
}

func (m *Manager) monitorSAM(ctx context.Context, address string) <-chan struct{} {
	lost := make(chan struct{})
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		failures := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", address)
			if err == nil {
				err = samHello(conn, 5*time.Second)
				if err == nil {
					_, err = conn.Write([]byte("QUIT\n"))
				}
				_ = conn.Close()
			}
			if err == nil {
				failures = 0
				continue
			}
			failures++
			if failures == 3 {
				close(lost)
				return
			}
		}
	}()
	return lost
}
func (m *Manager) childExited() <-chan struct{} {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.childDone == nil {
		never := make(chan struct{})
		return never
	}
	return m.childDone
}

func (m *Manager) setStatus(status Status) { m.mu.Lock(); m.status = status; m.mu.Unlock() }

func (m *Manager) setAddress(address string) {
	m.mu.Lock()
	changed := m.address != address
	m.address = address
	m.mu.Unlock()
	m.addressOnce.Do(func() { close(m.addressReady) })
	if changed {
		log.Printf("[INFO] I2P: http://%s", address)
	}
}

func (m *Manager) WaitAddress(ctx context.Context) string {
	if m == nil || !m.configSnapshot().Enabled {
		return ""
	}
	if address := m.Address(); address != "" {
		return address
	}
	select {
	case <-ctx.Done():
		return ""
	case <-m.addressReady:
		return m.Address()
	}
}
func (m *Manager) Status() Status {
	if m == nil {
		return Status{State: "disabled", Provider: "none"}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	status := m.status
	if !m.cfg.Expose {
		status.Address = ""
	}
	return status
}
func (m *Manager) Address() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.address
}

func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.cancel()
	m.closeResources()
	return nil
}

func (m *Manager) closeResources() {
	m.mu.Lock()
	forward, control, web, backend, cmd, done := m.forward, m.control, m.web, m.backend, m.command, m.childDone
	stopProbe := m.probeCancel
	m.forward, m.control, m.web, m.backend, m.command, m.childDone = nil, nil, nil, nil, nil, nil
	m.probeCancel = nil
	m.samAddress = ""
	m.address = ""
	m.mu.Unlock()
	if stopProbe != nil {
		stopProbe()
	}
	if forward != nil {
		_ = forward.Close()
	}
	if control != nil {
		_ = control.Close()
	}
	if web != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = web.Shutdown(ctx)
		cancel()
	}
	if backend != nil {
		_ = backend.Close()
	}
	if cmd != nil && cmd.Process != nil {
		terminateManagedProcess(cmd)
		if done != nil {
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		}
	}
}

func stripI2PHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for key := range r.Header {
			if strings.HasPrefix(strings.ToLower(key), "x-i2p-") {
				r.Header.Del(key)
			}
		}
		next.ServeHTTP(w, r)
	})
}
