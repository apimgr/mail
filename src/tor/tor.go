package tor

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cretz/bine/control"
	"github.com/pires/go-proxyproto"
	"golang.org/x/net/proxy"

	"github.com/apimgr/mail/src/config"
	"github.com/apimgr/mail/src/paths"
)

type Status struct {
	Enabled            bool         `json:"enabled"`
	Running            bool         `json:"running"`
	State              string       `json:"state"`
	Address            string       `json:"onion_address,omitempty"`
	Outbound           bool         `json:"outbound"`
	PID                int          `json:"pid,omitempty"`
	Version            string       `json:"version"`
	BootstrapPercent   int          `json:"bootstrap_percent"`
	CircuitEstablished bool         `json:"circuit_established"`
	Vanity             VanityStatus `json:"vanity"`
}

type ValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

type VanityStatus struct {
	State          string   `json:"state"`
	Prefix         string   `json:"prefix,omitempty"`
	Workers        int      `json:"workers,omitempty"`
	Attempts       uint64   `json:"attempts,omitempty"`
	Rate           float64  `json:"rate,omitempty"`
	ElapsedSeconds float64  `json:"elapsed_seconds,omitempty"`
	Candidates     []string `json:"candidates,omitempty"`
}

type vanitySearch struct {
	cancel context.CancelFunc
	state  VanityStatus
	start  time.Time
}

type Manager struct {
	mu           sync.RWMutex
	loopStarted  bool
	addressOnce  sync.Once
	cfg          config.TorConfig
	paths        *paths.Paths
	handler      http.Handler
	ctx          context.Context
	cancel       context.CancelFunc
	service      *service
	status       Status
	vanity       *vanitySearch
	address      string
	addressReady chan struct{}
	restart      chan struct{}
}

type service struct {
	cmd         *exec.Cmd
	ctrl        *control.Conn
	controlAddr string
	done        chan struct{}
	controlLost chan struct{}
	waitErr     error
	onion       string
	version     string
	circuit     bool
	listener    net.Listener
	http        *http.Server
	dialer      proxy.ContextDialer
	closeOnce   sync.Once
	stderr      *tailBuffer
	logFile     *os.File
}

type tailBuffer struct {
	mu   sync.Mutex
	data []byte
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data = append(b.data, p...)
	if len(b.data) > 8192 {
		b.data = bytes.Clone(b.data[len(b.data)-8192:])
	}
	return len(p), nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(bytes.Clone(b.data)))
}

type circuitAddr string

func (a circuitAddr) Network() string { return "tor" }
func (a circuitAddr) String() string  { return string(a) }

type circuitConn struct {
	net.Conn
	address circuitAddr
}

func (c *circuitConn) RemoteAddr() net.Addr { return c.address }

type circuitListener struct{ net.Listener }

func (l circuitListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		address, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok || address.IP.To4() != nil || len(address.IP) != net.IPv6len {
			_ = conn.Close()
			continue
		}
		id := circuitID(address.IP)
		return &circuitConn{Conn: conn, address: circuitAddr(fmt.Sprintf("tor:%d", id))}, nil
	}
}

func circuitID(address net.IP) uint32 {
	ipv6 := address.To16()
	if ipv6 == nil || address.To4() != nil {
		return 0
	}
	return binary.BigEndian.Uint32(ipv6[12:16])
}

var controlPortPattern = regexp.MustCompile(`^PORT=(127\.0\.0\.1:[0-9]{1,5})\n$`)
var onionPattern = regexp.MustCompile(`^[a-z2-7]{56}\.onion$`)
var errTorBinaryMissing = errors.New("tor binary not found")

func New(cfg config.TorConfig, appPaths *paths.Paths, handler http.Handler) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{cfg: cfg, paths: appPaths, handler: handler, ctx: ctx, cancel: cancel, status: Status{State: "disabled"}, addressReady: make(chan struct{}), restart: make(chan struct{}, 1)}
}

// HasBinary reports whether a configured or discoverable Tor executable is available.
func (m *Manager) HasBinary() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	binary := m.cfg.Binary
	m.mu.RUnlock()
	_, err := resolveBinary(binary)
	return err == nil
}

func (m *Manager) Start() {
	if m == nil || m.handler == nil || m.paths == nil {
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
	for m.ctx.Err() == nil {
		m.mu.RLock()
		cfg := m.cfg
		m.mu.RUnlock()
		svc, err := m.start(m.ctx, cfg)
		if err != nil {
			if m.ctx.Err() != nil {
				m.setStatus(Status{State: "disabled"})
				return
			}
			if errors.Is(err, errTorBinaryMissing) {
				m.setStatus(Status{State: "disabled"})
				log.Printf("[INFO] Tor binary not found, hidden service disabled")
				select {
				case <-m.ctx.Done():
					return
				case <-m.restart:
					continue
				}
			}
			m.setStatus(Status{Enabled: true, State: "unavailable"})
			log.Printf("[WARN] Tor hidden service unavailable: %v", err)
			select {
			case <-m.ctx.Done():
				return
			case <-m.restart:
				continue
			}
		}
		m.mu.Lock()
		m.service = svc
		pid := 0
		if svc.cmd != nil && svc.cmd.Process != nil {
			pid = svc.cmd.Process.Pid
		}
		m.status = Status{Enabled: true, Running: true, State: "healthy", Address: svc.onion, Outbound: svc.dialer != nil, PID: pid, Version: svc.version, BootstrapPercent: 100, CircuitEstablished: svc.circuit}
		m.mu.Unlock()
		select {
		case <-m.ctx.Done():
			_ = svc.close()
			m.mu.Lock()
			m.service = nil
			m.status = Status{State: "disabled"}
			m.mu.Unlock()
			return
		case <-svc.done:
			log.Printf("[WARN] Tor process crashed, attempting restart: %v", svc.waitErr)
			_ = svc.close()
			m.mu.Lock()
			m.service = nil
			m.status = Status{Enabled: true, State: "starting"}
			m.mu.Unlock()
		case <-svc.controlLost:
			log.Printf("[WARN] Tor control connection lost, restarting")
			_ = svc.close()
			m.mu.Lock()
			m.service = nil
			m.status = Status{Enabled: true, State: "starting"}
			m.mu.Unlock()
		case <-m.restart:
			_ = svc.close()
			m.mu.Lock()
			m.service = nil
			m.status = Status{Enabled: true, State: "starting"}
			m.mu.Unlock()
		}
		select {
		case <-m.ctx.Done():
			return
		case <-m.restart:
			continue
		case <-time.After(5 * time.Second):
		}
	}
}

// UpdateConfig replaces the Tor settings and restarts the managed process.
func (m *Manager) UpdateConfig(cfg config.TorConfig) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.cfg = cfg
	svc := m.service
	m.mu.Unlock()
	if svc != nil {
		_ = svc.close()
	}
	if m.startLoop() {
		select {
		case m.restart <- struct{}{}:
		default:
		}
	}
}

// Restart restarts Tor with the current settings.
func (m *Manager) Restart() error {
	return m.RestartContext(context.Background())
}

// RestartContext restarts Tor and stops waiting when the caller's context ends.
func (m *Manager) RestartContext(ctx context.Context) error {
	if m == nil {
		return errors.New("tor manager is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.RLock()
	svc := m.service
	m.mu.RUnlock()
	m.setStatus(Status{Enabled: true, State: "starting"})
	m.setAddress("")
	if svc != nil {
		_ = svc.close()
	}
	started := m.startLoop()
	if started {
		select {
		case m.restart <- struct{}{}:
		default:
		}
	}
	deadline := time.Now().Add(time.Duration(m.cfg.StartupTimeout+m.cfg.BootstrapTimeout+70) * time.Second)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-m.ctx.Done():
			return errors.New("tor manager stopped during restart")
		case <-ticker.C:
		}
		status := m.MaintenanceStatus()
		if status.Running && status.Address != "" {
			return nil
		}
		if status.State == "unavailable" || status.State == "disabled" {
			return fmt.Errorf("tor failed to restart from state %s", status.State)
		}
	}
	return errors.New("tor restart timed out")
}

// Validate reports configuration problems without changing the supplied configuration.
func (m *Manager) Validate() []ValidationError {
	if m == nil {
		return []ValidationError{{Field: "config", Message: "Tor manager is unavailable"}}
	}
	m.mu.RLock()
	cfg := m.cfg
	m.mu.RUnlock()
	return validateConfig(cfg)
}

func validateConfig(cfg config.TorConfig) []ValidationError {
	var errs []ValidationError
	if cfg.Binary != "" {
		if _, err := resolveBinary(cfg.Binary); err != nil {
			errs = append(errs, ValidationError{Field: "binary", Message: "must name an executable Tor binary"})
		}
	}
	checkRange := func(field string, value, min, max int) {
		if value < min || value > max {
			errs = append(errs, ValidationError{Field: field, Message: fmt.Sprintf("must be between %d and %d", min, max)})
		}
	}
	checkRange("max_circuits", cfg.MaxCircuits, 1, 128)
	checkRange("startup_timeout", cfg.StartupTimeout, 10, 300)
	checkRange("circuit_timeout", cfg.CircuitTimeout, 10, 300)
	checkRange("bootstrap_timeout", cfg.BootstrapTimeout, 30, 600)
	checkRange("max_streams_per_circuit", cfg.MaxStreamsPerCircuit, 10, 500)
	checkRange("num_intro_points", cfg.NumIntroPoints, 3, 10)
	checkRange("virtual_port", cfg.VirtualPort, 1, 65535)
	if !config.ValidTorBandwidth(cfg.BandwidthRate, false) {
		errs = append(errs, ValidationError{Field: "bandwidth_rate", Message: "must be a positive value with B, KB, MB, GB, or TB units"})
	}
	if !config.ValidTorBandwidth(cfg.BandwidthBurst, false) {
		errs = append(errs, ValidationError{Field: "bandwidth_burst", Message: "must be a positive value with B, KB, MB, GB, or TB units"})
	}
	if !config.ValidTorBandwidth(cfg.MaxMonthlyBandwidth, true) {
		errs = append(errs, ValidationError{Field: "max_monthly_bandwidth", Message: "must be a positive value with B, KB, MB, GB, or TB units, or unlimited"})
	}
	return errs
}

// MaintenanceStatus includes the onion address for the loopback-only operator channel.
func (m *Manager) MaintenanceStatus() Status {
	if m == nil {
		return Status{State: "disabled", Vanity: VanityStatus{State: "idle"}}
	}
	m.mu.RLock()
	status := m.status
	status.Address = m.address
	status.Vanity = m.vanityStatusLocked()
	m.mu.RUnlock()
	return status
}

func (m *Manager) Status() Status {
	if m == nil {
		return Status{State: "disabled"}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	status := m.status
	status.Vanity = m.vanityStatusLocked()
	if !m.cfg.Expose {
		status.Address = ""
	}
	return status
}

func (m *Manager) vanityStatusLocked() VanityStatus {
	if m.vanity != nil {
		status := m.vanity.state
		status.ElapsedSeconds = time.Since(m.vanity.start).Seconds()
		if status.ElapsedSeconds > 0 {
			status.Rate = float64(status.Attempts) / status.ElapsedSeconds
		}
		status.Candidates = m.candidatesLocked()
		if status.State == "idle" && len(status.Candidates) > 0 {
			status.State = "found"
		}
		return status
	}
	candidates := m.candidatesLocked()
	if len(candidates) > 0 {
		return VanityStatus{State: "found", Candidates: candidates}
	}
	return VanityStatus{State: "idle", Candidates: []string{}}
}

func (m *Manager) candidatesLocked() []string {
	if m.paths == nil {
		return []string{}
	}
	entries, err := os.ReadDir(filepath.Join(m.paths.Data, "tor", "vanity"))
	if err != nil {
		return []string{}
	}
	var candidates []string
	for _, entry := range entries {
		if entry.IsDir() && onionPattern.MatchString(entry.Name()+".onion") {
			candidates = append(candidates, entry.Name()+".onion")
		}
	}
	sort.Strings(candidates)
	return candidates
}

func (m *Manager) OnionAddress() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.address
}

func (m *Manager) WaitOnionAddress(ctx context.Context) string {
	if m == nil {
		return ""
	}
	if address := m.OnionAddress(); address != "" {
		return address
	}
	select {
	case <-ctx.Done():
		return ""
	case <-m.addressReady:
		return m.OnionAddress()
	}
}

func (m *Manager) setAddress(address string) {
	m.mu.Lock()
	changed := m.address != address
	m.address = address
	m.mu.Unlock()
	m.addressOnce.Do(func() { close(m.addressReady) })
	if changed {
		log.Printf("[INFO] Tor: http://%s", address)
	}
}

func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	svc := m.service
	m.mu.RUnlock()
	var err error
	if svc != nil {
		err = svc.close()
	}
	m.cancel()
	return err
}

func (m *Manager) setStatus(status Status) {
	m.mu.Lock()
	m.status = status
	m.mu.Unlock()
}

func (m *Manager) start(ctx context.Context, cfg config.TorConfig) (*service, error) {
	binary, err := resolveBinary(cfg.Binary)
	if err != nil {
		return nil, err
	}
	m.setStatus(Status{Enabled: true, State: "starting"})
	configDir := filepath.Join(m.paths.Config, "tor")
	dataDir := filepath.Join(m.paths.Data, "tor")
	hsDir := filepath.Join(dataDir, "site")
	for _, dir := range []string{configDir, dataDir, hsDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create Tor directory: %w", err)
		}
		if err := enforcePrivate(dir, 0o700); err != nil {
			return nil, fmt.Errorf("secure Tor directory: %w", err)
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("bind Tor backend listener: %w", err)
	}
	backendPort := listener.Addr().(*net.TCPAddr).Port
	torrc := filepath.Join(configDir, "torrc")
	if err := os.WriteFile(torrc, []byte(renderConfig(cfg, dataDir, hsDir, backendPort)), 0o600); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("write Tor configuration: %w", err)
	}
	if err := enforcePrivate(torrc, 0o600); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("secure Tor configuration: %w", err)
	}
	if err := os.MkdirAll(m.paths.Log, 0o700); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("create Tor log directory: %w", err)
	}
	logFile, err := os.OpenFile(filepath.Join(m.paths.Log, "tor.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("open Tor log: %w", err)
	}
	if err := enforcePrivate(logFile.Name(), 0o600); err != nil {
		_ = logFile.Close()
		_ = listener.Close()
		return nil, fmt.Errorf("secure Tor log: %w", err)
	}
	controlFile := filepath.Join(dataDir, "control_port")
	_ = os.Remove(controlFile)
	cmd := exec.CommandContext(ctx, binary, "-f", torrc)
	output := &tailBuffer{}
	cmd.Stdout = io.MultiWriter(output, logFile)
	cmd.Stderr = io.MultiWriter(output, logFile)
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		_ = listener.Close()
		return nil, fmt.Errorf("start Tor process: %w", err)
	}
	svc := &service{cmd: cmd, done: make(chan struct{}), controlLost: make(chan struct{}, 1), listener: listener, stderr: output, logFile: logFile}
	go func() { svc.waitErr = cmd.Wait(); _ = logFile.Close(); close(svc.done) }()
	addressResult := make(chan string, 1)
	addressCtx, addressCancel := context.WithCancel(ctx)
	defer addressCancel()
	go func() {
		address, addressErr := waitHostname(addressCtx, filepath.Join(hsDir, "hostname"))
		if addressErr == nil {
			m.setAddress(address)
			addressResult <- address
		}
	}()
	keepService := false
	cleanup := func() { _ = svc.close() }
	defer func() {
		if !keepService {
			cleanup()
		}
	}()
	backend := circuitListener{Listener: &proxyproto.Listener{
		Listener:   listener,
		ConnPolicy: func(proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) { return proxyproto.REQUIRE, nil },
	}}
	svc.http = &http.Server{Handler: m.handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second}
	go func() { _ = svc.http.Serve(backend) }()

	startupCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.StartupTimeout)*time.Second)
	defer cancel()
	address, err := waitControlPort(startupCtx, cmd, svc.done, controlFile)
	if err != nil {
		return nil, fmt.Errorf("%w; tor output: %s", err, output.String())
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, 10*time.Second)
	defer dialCancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("connect Tor control port: %w", err)
	}
	svc.ctrl = control.NewConn(textproto.NewConn(conn))
	svc.controlAddr = address
	if err := svc.ctrl.Authenticate(""); err != nil {
		return nil, fmt.Errorf("authenticate Tor control connection: %w; tor output: %s", err, output.String())
	}
	events := make(chan control.Event, 64)
	if err := svc.ctrl.AddEventListener(events, control.EventCodeStatusClient, control.EventCodeHSDesc); err != nil {
		return nil, fmt.Errorf("subscribe to Tor bootstrap events: %w", err)
	}
	if err := svc.ctrl.SetConf(control.NewKeyVal("DisableNetwork", "0")); err != nil {
		return nil, fmt.Errorf("enable Tor network bootstrap: %w", err)
	}
	bootstrapCtx, bootstrapCancel := context.WithTimeout(ctx, time.Duration(cfg.BootstrapTimeout)*time.Second)
	defer bootstrapCancel()
	if err := waitBootstrap(bootstrapCtx, svc.ctrl, events); err != nil {
		return nil, err
	}
	select {
	case svc.onion = <-addressResult:
	case <-bootstrapCtx.Done():
		return nil, fmt.Errorf("tor hidden-service hostname unavailable: %w", bootstrapCtx.Err())
	}
	for _, path := range []string{
		filepath.Join(hsDir, "hostname"),
		filepath.Join(hsDir, "hs_ed25519_secret_key"),
		filepath.Join(hsDir, "hs_ed25519_public_key"),
		filepath.Join(dataDir, "tor.pid"),
		filepath.Join(dataDir, "control_port"),
		filepath.Join(dataDir, "control_auth_cookie"),
	} {
		if err := enforcePrivate(path, 0o600); err != nil {
			return nil, fmt.Errorf("secure Tor file: %w", err)
		}
	}
	descriptorCtx, descriptorCancel := context.WithTimeout(ctx, 60*time.Second)
	defer descriptorCancel()
	if err := waitDescriptor(descriptorCtx, events); err != nil {
		log.Printf("[WARN] Tor hidden-service descriptor publication timed out: %v", err)
	}
	go monitorControlEvents(events, svc.controlLost, svc.done)
	go monitorControlHealth(ctx, svc.controlAddr, svc.controlLost, svc.done)
	if cfg.UseNetwork {
		if values, infoErr := svc.ctrl.GetInfo("net/listeners/socks"); infoErr == nil && len(values) > 0 {
			if d, dialerErr := proxy.SOCKS5("tcp", values[0].Val, nil, proxy.Direct); dialerErr == nil {
				if contextDialer, ok := d.(proxy.ContextDialer); ok {
					svc.dialer = contextDialer
				}
			}
		}
	}
	keepService = true
	return svc, nil
}

func monitorControlEvents(events <-chan control.Event, controlLost chan<- struct{}, done <-chan struct{}) {
	for range events {
	}
	signalControlLost(controlLost, done)
}

func monitorControlHealth(ctx context.Context, address string, controlLost chan<- struct{}, done <-chan struct{}) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-ticker.C:
		}
		probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := probeControl(probeCtx, address)
		cancel()
		if err != nil {
			signalControlLost(controlLost, done)
			return
		}
	}
}

func probeControl(ctx context.Context, address string) error {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
	}
	controlConn := control.NewConn(textproto.NewConn(conn))
	if err := controlConn.Authenticate(""); err != nil {
		return err
	}
	_, err = controlConn.GetInfo("version")
	return err
}

func signalControlLost(controlLost chan<- struct{}, done <-chan struct{}) {
	select {
	case controlLost <- struct{}{}:
	case <-done:
	}
}

func waitDescriptor(ctx context.Context, events <-chan control.Event) error {
	timer := time.NewTimer(60 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return errors.New("publication wait exceeded 60 seconds")
		case event, ok := <-events:
			if !ok {
				return errors.New("tor control event stream closed")
			}
			descriptor, ok := event.(*control.HSDescEvent)
			if !ok {
				continue
			}
			if descriptor.Action == "UPLOADED" {
				return nil
			}
			if descriptor.Action == "FAILED" {
				log.Printf("[WARN] Tor hidden-service descriptor upload failed: %s", descriptor.Raw)
			}
		}
	}
}

func resolveBinary(binary string) (string, error) {
	if binary != "" {
		info, err := os.Stat(binary)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			return "", fmt.Errorf("%w: configured path %s", errTorBinaryMissing, binary)
		}
		return binary, nil
	}
	for _, candidate := range []string{"/usr/bin/tor", "/usr/sbin/tor", "/usr/local/bin/tor", "/opt/homebrew/bin/tor"} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	if candidate, err := exec.LookPath("tor"); err == nil {
		return candidate, nil
	}
	return "", errTorBinaryMissing
}

func renderConfig(cfg config.TorConfig, dataDir, hsDir string, backendPort int) string {
	safeLogging := 0
	if cfg.SafeLogging {
		safeLogging = 1
	}
	closeCircuit := 0
	if cfg.CloseCircuitOnStreamLimit {
		closeCircuit = 1
	}
	socks := "SocksPort 0"
	if cfg.UseNetwork {
		socks = "SocksPort 127.0.0.1:auto"
	}
	accounting := ""
	if !strings.EqualFold(cfg.MaxMonthlyBandwidth, "unlimited") {
		accounting = "AccountingStart month 1 00:00\nAccountingMax " + cfg.MaxMonthlyBandwidth + "\n"
	}
	socksPolicy := ""
	if cfg.UseNetwork {
		socksPolicy = "SocksPolicy accept 127.0.0.1\n"
	}
	return fmt.Sprintf("DataDirectory %q\nPidFile %q\nControlPort 127.0.0.1:auto\nControlPortWriteToFile %q\nCookieAuthentication 1\nDisableNetwork 1\n__OwningControllerProcess %d\n%s\n%sSafeLogging %d\nMaxCircuitDirtiness 600\nMaxClientCircuitsPending %d\nLearnCircuitBuildTimeout 0\nCircuitBuildTimeout %d\nBandwidthRate %s\nBandwidthBurst %s\n%sExitRelay 0\nExitPolicy reject *:*\nORPort 0\nDirPort 0\nPublishServerDescriptor 0\nVanguardsLiteEnabled 1\nHiddenServiceDir %q\nHiddenServiceVersion 3\nHiddenServiceNumIntroductionPoints %d\nHiddenServiceMaxStreams %d\nHiddenServiceMaxStreamsCloseCircuit %d\nHiddenServicePort %d 127.0.0.1:%d\nHiddenServiceExportCircuitID haproxy\n", dataDir, filepath.Join(dataDir, "tor.pid"), filepath.Join(dataDir, "control_port"), os.Getpid(), socks, socksPolicy, safeLogging, cfg.MaxCircuits, cfg.CircuitTimeout, cfg.BandwidthRate, cfg.BandwidthBurst, accounting, hsDir, cfg.NumIntroPoints, cfg.MaxStreamsPerCircuit, closeCircuit, cfg.VirtualPort, backendPort)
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
		probe, err := os.CreateTemp(path, ".tor-probe-*")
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

func waitControlPort(ctx context.Context, cmd *exec.Cmd, done <-chan struct{}, file string) (string, error) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return "", fmt.Errorf("tor exited before opening its control port: %v", cmd.ProcessState)
		default:
		}
		if data, err := os.ReadFile(file); err == nil {
			if match := controlPortPattern.FindSubmatch(data); match != nil {
				address := string(match[1])
				_, portText, err := net.SplitHostPort(address)
				port, parseErr := strconv.Atoi(portText)
				if err == nil && parseErr == nil && port > 0 && port <= 65535 {
					return address, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("wait for Tor control port: %w", ctx.Err())
		case <-done:
			return "", fmt.Errorf("tor exited before opening its control port: %v", cmd.ProcessState)
		case <-ticker.C:
		}
	}
}

func waitBootstrap(ctx context.Context, ctrl *control.Conn, events <-chan control.Event) error {
	if info, err := ctrl.GetInfo("status/bootstrap-phase"); err == nil && len(info) > 0 && strings.Contains(info[0].Val, "PROGRESS=100") {
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("tor bootstrap timeout: %w", ctx.Err())
		case event, ok := <-events:
			if !ok {
				return errors.New("tor control event stream closed during bootstrap")
			}
			status, ok := event.(*control.StatusEvent)
			if !ok || status.Action != "BOOTSTRAP" {
				continue
			}
			if status.Severity == "WARN" || status.Severity == "ERR" {
				log.Printf("[DEBUG] Tor bootstrap warning: %s", status.Raw)
			}
			if status.Arguments["PROGRESS"] == "100" {
				return nil
			}
		}
	}
}

func waitHostname(ctx context.Context, file string) (string, error) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if data, err := os.ReadFile(file); err == nil {
			address := strings.TrimSpace(string(data))
			if onionPattern.MatchString(address) {
				return address, nil
			}
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("tor hidden-service hostname unavailable: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func (s *service) close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		if s.ctrl != nil {
			_ = s.ctrl.Signal("SHUTDOWN")
			_ = s.ctrl.Close()
		}
		if s.http != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = s.http.Shutdown(ctx)
			cancel()
		}
		if s.cmd != nil && s.cmd.Process != nil {
			select {
			case <-s.done:
			case <-time.After(10 * time.Second):
				_ = s.cmd.Process.Signal(os.Interrupt)
				select {
				case <-s.done:
				case <-time.After(5 * time.Second):
					_ = s.cmd.Process.Kill()
					<-s.done
				}
			}
		}
	})
	return closeErr
}
