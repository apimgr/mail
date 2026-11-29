package tor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base32"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

const (
	secretKeyHeader = "== ed25519v1-secret: type0 ==\x00\x00\x00"
	publicKeyHeader = "== ed25519v1-public: type0 ==\x00\x00\x00"
)

var vanityAlphabet = regexpMustCompile("^[a-z2-7]{1,6}$")

var (
	ErrValidation         = errors.New("tor request validation failed")
	ErrConflict           = errors.New("tor operation conflicts with current state")
	ErrCandidateNotFound  = errors.New("tor candidate not found")
	ErrCandidateAmbiguous = errors.New("tor candidate is ambiguous")
	ErrIdentityMismatch   = errors.New("tor identity mismatch")
)

// RegenerateAddress permanently replaces the current hidden-service identity.
func (m *Manager) RegenerateAddress() (string, string, error) {
	if m == nil || m.paths == nil {
		return "", "", errors.New("tor manager is unavailable")
	}
	previous := m.OnionAddress()
	if err := m.stopService(); err != nil {
		return "", previous, err
	}
	if err := os.RemoveAll(filepath.Join(m.paths.Data, "tor", "site")); err != nil {
		return "", previous, fmt.Errorf("remove old Tor identity: %w", err)
	}
	if err := m.Restart(); err != nil {
		return "", previous, err
	}
	return m.OnionAddress(), previous, nil
}

// StartVanity starts an in-process v3 onion key search.
func (m *Manager) StartVanity(prefix string, workers int) (VanityStatus, error) {
	if m == nil || m.paths == nil {
		return VanityStatus{}, errors.New("tor manager is unavailable")
	}
	prefix = strings.ToLower(prefix)
	if !vanityAlphabet.MatchString(prefix) {
		return VanityStatus{}, fmt.Errorf("%w: prefix must contain 1 to 6 lowercase base32 characters (a-z, 2-7); longer prefixes require an external GPU-capable tool", ErrValidation)
	}
	maxWorkers := runtime.NumCPU()
	if workers == 0 {
		workers = maxWorkers - 1
		if workers < 1 {
			workers = 1
		}
	}
	if workers < 1 || workers > maxWorkers {
		return VanityStatus{}, fmt.Errorf("%w: workers must be between 1 and %d", ErrValidation, maxWorkers)
	}
	m.mu.Lock()
	if m.vanity != nil && m.vanity.state.State == "running" {
		current := m.vanity.state.Prefix
		m.mu.Unlock()
		return VanityStatus{}, fmt.Errorf("%w: vanity search for prefix %q is already running", ErrConflict, current)
	}
	ctx, cancel := context.WithCancel(m.ctx)
	search := &vanitySearch{cancel: cancel, start: time.Now(), state: VanityStatus{State: "running", Prefix: prefix, Workers: workers}}
	m.vanity = search
	m.mu.Unlock()
	go m.runVanity(ctx, search)
	return search.state, nil
}

func (m *Manager) runVanity(ctx context.Context, search *vanitySearch) {
	var attempts atomic.Uint64
	for worker := 0; worker < search.state.Workers; worker++ {
		go func() {
			for ctx.Err() == nil {
				pub, private, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					continue
				}
				address := onionAddress(pub)
				attempts.Add(1)
				if strings.HasPrefix(address, search.state.Prefix) {
					if err := m.storeCandidate(address, private, pub); err != nil {
						continue
					}
					m.mu.Lock()
					search.state.State = "found"
					search.state.Attempts = attempts.Load()
					m.mu.Unlock()
					search.cancel()
					return
				}
			}
		}()
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			m.mu.Lock()
			if m.vanity == search {
				if search.state.State == "running" {
					search.state.State = "idle"
				}
				search.state.Attempts = attempts.Load()
			}
			m.mu.Unlock()
			return
		case <-ticker.C:
			m.mu.Lock()
			search.state.Attempts = attempts.Load()
			m.mu.Unlock()
		}
	}
}

// StopVanity cancels the active search and retains all candidates already found.
func (m *Manager) StopVanity() (bool, []string) {
	if m == nil {
		return false, []string{}
	}
	m.mu.Lock()
	search := m.vanity
	stopped := search != nil && search.state.State == "running"
	if stopped {
		search.cancel()
		search.state.State = "idle"
	}
	candidates := m.candidatesLocked()
	m.mu.Unlock()
	return stopped, candidates
}

// ApplyVanity activates one candidate by full address or unique address prefix.
func (m *Manager) ApplyVanity(address string) (string, error) {
	if m == nil || m.paths == nil {
		return "", errors.New("tor manager is unavailable")
	}
	return m.applyCandidate(address, "")
}

// ImportKeys validates an absolute Tor key directory and activates the identity.
func (m *Manager) ImportKeys(path string) (string, error) {
	if m == nil || m.paths == nil {
		return "", errors.New("tor manager is unavailable")
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%w: key directory path must be absolute", ErrValidation)
	}
	address, secret, public, err := readKeyDirectory(path)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrValidation, err)
	}
	if err := m.storeCandidate(address, secret, public); err != nil {
		return "", err
	}
	return m.applyCandidate(address, "")
}

func (m *Manager) applyCandidate(address, path string) (string, error) {
	candidates := m.MaintenanceStatus().Vanity.Candidates
	if address == "" {
		if len(candidates) != 1 {
			if len(candidates) == 0 {
				return "", fmt.Errorf("%w: no vanity candidates are available", ErrCandidateNotFound)
			}
			return "", fmt.Errorf("%w: candidate address is required; candidates: %s", ErrCandidateAmbiguous, strings.Join(candidates, ", "))
		}
		address = candidates[0]
	}
	var matches []string
	for _, candidate := range candidates {
		if candidate == address || strings.HasPrefix(strings.TrimSuffix(candidate, ".onion"), strings.TrimSuffix(address, ".onion")) {
			matches = append(matches, candidate)
		}
	}
	if len(matches) != 1 {
		if len(matches) == 0 {
			return "", fmt.Errorf("%w: no candidate matches the address", ErrCandidateNotFound)
		}
		return "", fmt.Errorf("%w: candidate address matched %d candidates: %s", ErrCandidateAmbiguous, len(matches), strings.Join(matches, ", "))
	}
	address = matches[0]
	if path == "" {
		path = filepath.Join(m.paths.Data, "tor", "vanity", strings.TrimSuffix(address, ".onion"))
	}
	validatedAddress, secret, public, err := readKeyDirectory(path)
	if err != nil {
		return "", err
	}
	if validatedAddress != address {
		return "", fmt.Errorf("%w: candidate hostname does not match its key identity", ErrIdentityMismatch)
	}
	if err := m.stopService(); err != nil {
		return "", err
	}
	site := filepath.Join(m.paths.Data, "tor", "site")
	if err := os.RemoveAll(site); err != nil {
		return "", fmt.Errorf("remove previous Tor identity: %w", err)
	}
	if err := writeTorKeyDirectory(site, address, secret, public); err != nil {
		return "", err
	}
	if err := m.Restart(); err != nil {
		return "", err
	}
	if got := m.OnionAddress(); got != address {
		return "", fmt.Errorf("tor published %q after applying candidate %q", got, address)
	}
	if strings.Contains(path, string(filepath.Separator)+"vanity"+string(filepath.Separator)) {
		if err := os.RemoveAll(path); err != nil {
			return "", fmt.Errorf("remove applied Tor candidate: %w", err)
		}
	}
	return address, nil
}

func (m *Manager) stopService() error {
	m.mu.RLock()
	svc := m.service
	m.mu.RUnlock()
	if svc == nil {
		return nil
	}
	return svc.close()
}

func (m *Manager) storeCandidate(address string, private ed25519.PrivateKey, public ed25519.PublicKey) error {
	if !onionPattern.MatchString(address) || len(private) != ed25519.PrivateKeySize || len(public) != ed25519.PublicKeySize {
		return errors.New("invalid Tor candidate key material")
	}
	root := filepath.Join(m.paths.Data, "tor", "vanity")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return fmt.Errorf("create vanity candidate directory: %w", err)
	}
	if err := enforcePrivate(root, 0o700); err != nil {
		return err
	}
	target := filepath.Join(root, strings.TrimSuffix(address, ".onion"))
	tmp, err := os.MkdirTemp(root, ".candidate-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if err := writeKeyFiles(tmp, address, private, public); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("publish vanity candidate: %w", err)
		}
	}
	return nil
}

func readKeyDirectory(dir string) (string, ed25519.PrivateKey, ed25519.PublicKey, error) {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return "", nil, nil, errors.New("tor key path must be a readable directory")
	}
	hostnameBytes, err := os.ReadFile(filepath.Join(dir, "hostname"))
	if err != nil {
		return "", nil, nil, errors.New("tor key directory is missing hostname")
	}
	address := strings.TrimSpace(string(hostnameBytes))
	if !onionPattern.MatchString(address) {
		return "", nil, nil, errors.New("tor key directory has a malformed v3 hostname")
	}
	secretBytes, err := os.ReadFile(filepath.Join(dir, "hs_ed25519_secret_key"))
	if err != nil {
		return "", nil, nil, errors.New("tor key directory is missing the secret key")
	}
	publicBytes, err := os.ReadFile(filepath.Join(dir, "hs_ed25519_public_key"))
	if err != nil {
		return "", nil, nil, errors.New("tor key directory is missing the public key")
	}
	if len(secretBytes) != len(secretKeyHeader)+ed25519.PrivateKeySize || string(secretBytes[:len(secretKeyHeader)]) != secretKeyHeader {
		return "", nil, nil, errors.New("tor secret key has an invalid format")
	}
	if len(publicBytes) != len(publicKeyHeader)+ed25519.PublicKeySize || string(publicBytes[:len(publicKeyHeader)]) != publicKeyHeader {
		return "", nil, nil, errors.New("tor public key has an invalid format")
	}
	priv := ed25519.PrivateKey(bytes.Clone(secretBytes[len(secretKeyHeader):]))
	pub := ed25519.PublicKey(bytes.Clone(publicBytes[len(publicKeyHeader):]))
	if !bytes.Equal(priv[32:], pub) || onionAddress(pub) != address {
		return "", nil, nil, errors.New("tor key files do not match the hostname identity")
	}
	return address, priv, pub, nil
}

func writeTorKeyDirectory(dir, address string, private ed25519.PrivateKey, public ed25519.PublicKey) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create Tor site directory: %w", err)
	}
	if err := enforcePrivate(dir, 0o700); err != nil {
		return err
	}
	return writeKeyFiles(dir, address, private, public)
}

func writeKeyFiles(dir, address string, private ed25519.PrivateKey, public ed25519.PublicKey) error {
	files := map[string][]byte{
		"hostname":              []byte(address + "\n"),
		"hs_ed25519_secret_key": append([]byte(secretKeyHeader), private...),
		"hs_ed25519_public_key": append([]byte(publicKeyHeader), public...),
	}
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			return fmt.Errorf("write Tor key file %s: %w", name, err)
		}
		if err := enforcePrivate(path, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func onionAddress(public ed25519.PublicKey) string {
	version := []byte{3}
	sum := sha3.Sum256(append(append([]byte(".onion checksum"), public...), version...))
	data := append(append(append([]byte{}, public...), sum[:2]...), version...)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(data)) + ".onion"
}

func regexpMustCompile(pattern string) *regexp.Regexp { return regexp.MustCompile(pattern) }
