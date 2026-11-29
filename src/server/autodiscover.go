package server

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/apimgr/mail/src/common/api"
)

type autodiscoverAPI struct {
	CurrentVersion string `json:"current_version"`
}

type autodiscoverData struct {
	Name          string                       `json:"name"`
	Version       string                       `json:"version"`
	API           autodiscoverAPI              `json:"api"`
	URLs          []string                     `json:"urls"`
	Onion         string                       `json:"onion,omitempty"`
	I2P           string                       `json:"i2p,omitempty"`
	CLIVersions   map[string]map[string]string `json:"cli_versions"`
	CLIMinVersion string                       `json:"cli_min_version,omitempty"`
}

func (s *Server) handleAutodiscover(w http.ResponseWriter, r *http.Request) {
	data := autodiscoverData{
		Name:        "mail",
		Version:     applicationVersion(),
		API:         autodiscoverAPI{CurrentVersion: api.Version},
		URLs:        []string{},
		CLIVersions: s.cliVersions(),
	}
	if s.cfg != nil {
		data.CLIMinVersion = strings.TrimSpace(s.cfg.Server.Update.CLIMinVersion)
	}

	overlayRequest := s.isTorRequest(r) || s.isI2PRequest(r)
	if !overlayRequest {
		data.URLs = s.discoverPublicOrigins(r)
	}
	if s.cfg != nil && s.cfg.Server.Tor.Expose && s.torManager != nil {
		status := s.torManager.Status()
		if status.Running && status.Address != "" {
			data.Onion = status.Address
		}
	}
	if s.cfg != nil && s.cfg.Server.I2P.Expose && s.i2pManager != nil {
		status := s.i2pManager.Status()
		if status.Running && status.Address != "" {
			data.I2P = status.Address
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (s *Server) cliVersions() map[string]map[string]string {
	directory := s.cliBinaryDirectory()
	stamp := cliDirectoryStamp(directory)
	s.cliCatalogMu.Lock()
	defer s.cliCatalogMu.Unlock()
	if s.cliCatalog != nil && s.cliCatalogDir == directory && s.cliCatalogStamp == stamp {
		return cloneCLIVersions(s.cliCatalog)
	}
	s.cliCatalog = s.scanCLIVersions(directory)
	s.cliCatalogDir = directory
	s.cliCatalogStamp = stamp
	return cloneCLIVersions(s.cliCatalog)
}

func (s *Server) scanCLIVersions(directory string) map[string]map[string]string {
	versions := make(map[string]map[string]string)
	if directory == "" {
		return versions
	}
	for _, name := range []string{"version.txt", "sha256.txt"} {
		info, err := os.Lstat(filepath.Join(directory, name))
		if err != nil || !info.Mode().IsRegular() {
			return versions
		}
	}
	versionData, err := os.ReadFile(filepath.Join(directory, "version.txt"))
	if err != nil {
		return versions
	}
	version := strings.TrimSpace(string(versionData))
	if version == "" {
		return versions
	}
	checksums, err := os.Open(filepath.Join(directory, "sha256.txt"))
	if err != nil {
		return versions
	}
	defer func() { _ = checksums.Close() }()
	want := make(map[string]string)
	scanner := bufio.NewScanner(checksums)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 2 {
			digest := strings.ToLower(strings.TrimPrefix(fields[0], "*"))
			if decoded, decodeErr := hex.DecodeString(digest); decodeErr == nil && len(decoded) == sha256.Size {
				want[strings.TrimLeft(fields[1], "*")] = digest
			}
		}
	}
	if scanner.Err() != nil {
		return versions
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return versions
	}
	prefix := "mail-cli-"
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		platform := strings.TrimPrefix(entry.Name(), prefix)
		platform = strings.TrimSuffix(platform, ".exe")
		if platform == "" || !validCLIPlatform(platform) {
			continue
		}
		file, openErr := os.Open(filepath.Join(directory, entry.Name()))
		if openErr != nil {
			continue
		}
		info, statErr := file.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			_ = file.Close()
			continue
		}
		hash := sha256.New()
		_, copyErr := io.Copy(hash, file)
		closeErr := file.Close()
		if copyErr != nil || closeErr != nil {
			continue
		}
		actual := hex.EncodeToString(hash.Sum(nil))
		if expected := want[entry.Name()]; expected == "" || actual != expected {
			if _, warned := s.contentWarnings.LoadOrStore("cli-"+entry.Name(), struct{}{}); !warned {
				log.Printf("[WARN] CLI binary checksum mismatch or missing for %s", entry.Name())
			}
			continue
		}
		versions[platform] = map[string]string{"version": version, "sha256": actual}
	}
	return versions
}

func cliDirectoryStamp(directory string) string {
	if directory == "" {
		return ""
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return "missing"
	}
	var stamp strings.Builder
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			stamp.WriteString(entry.Name() + "!;")
			continue
		}
		stamp.WriteString(entry.Name())
		stamp.WriteByte(':')
		stamp.WriteString(strconv.FormatInt(info.Size(), 10))
		stamp.WriteByte(':')
		stamp.WriteString(strconv.FormatInt(info.ModTime().UnixNano(), 10))
		stamp.WriteByte(':')
		stamp.WriteString(info.Mode().String())
		stamp.WriteByte(';')
	}
	return stamp.String()
}

func cloneCLIVersions(source map[string]map[string]string) map[string]map[string]string {
	versions := make(map[string]map[string]string, len(source))
	for platform, metadata := range source {
		copy := make(map[string]string, len(metadata))
		for key, value := range metadata {
			copy[key] = value
		}
		versions[platform] = copy
	}
	return versions
}

func (s *Server) cliBinaryDirectory() string {
	if s == nil || s.appPaths == nil || strings.TrimSpace(s.appPaths.Data) == "" {
		return ""
	}
	directory := filepath.Join(s.appPaths.Data, "cli")
	if s.cfg != nil && strings.TrimSpace(s.cfg.CLI.BinaryDownload.Dir) != "" {
		directory = strings.ReplaceAll(s.cfg.CLI.BinaryDownload.Dir, "{data_dir}", s.appPaths.Data)
		if !filepath.IsAbs(directory) {
			directory = filepath.Join(s.appPaths.Data, directory)
		}
	}
	return filepath.Clean(directory)
}

func (s *Server) handleCLIBinaryDownload(w http.ResponseWriter, r *http.Request) {
	if s.cfg != nil && s.cfg.CLI.BinaryDownload.RequireAuth {
		started := time.Now()
		valid, err := s.hasValidBearerToken(r)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SERVICE_UNAVAILABLE", "message": "Token validation is unavailable"})
			return
		}
		if !valid {
			if strings.HasPrefix(r.UserAgent(), "mail-cli/") {
				s.auditRequest(r, "cli.token_rejected", "anonymous", map[string]any{"token_prefix": bearerTokenPrefix(r)})
			}
			s.writeInvalidCredentials(w, r, started, `Bearer error="invalid_token"`)
			return
		}
	}
	name := chi.URLParam(r, "binary")
	if !strings.HasPrefix(name, "mail-cli-") || strings.ContainsAny(name, `/\\`) {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND", "message": "CLI binary not found"})
		return
	}
	platform := strings.TrimPrefix(name, "mail-cli-")
	platform = strings.TrimSuffix(platform, ".exe")
	if !validCLIPlatform(platform) || (strings.HasPrefix(platform, "windows-") != strings.HasSuffix(name, ".exe")) {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND", "message": "CLI binary not found"})
		return
	}
	versions := s.cliVersions()
	metadata, ok := versions[platform]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND", "message": "CLI binary not found"})
		return
	}
	expectedName := "mail-cli-" + platform
	if strings.HasPrefix(platform, "windows-") {
		expectedName += ".exe"
	}
	if name != expectedName {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND", "message": "CLI binary not found"})
		return
	}
	path := filepath.Join(s.cliBinaryDirectory(), expectedName)
	file, err := os.Open(path)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND", "message": "CLI binary not found"})
		return
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND", "message": "CLI binary not found"})
		return
	}
	actual := sha256.New()
	if _, err := io.Copy(actual, file); err != nil || hex.EncodeToString(actual.Sum(nil)) != metadata["sha256"] {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND", "message": "CLI binary not found"})
		return
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND", "message": "CLI binary not found"})
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	s.auditRequest(r, "cli.update_started", "server", map[string]any{"os_arch": platform, "version": metadata["version"]})
	http.ServeContent(w, r, name, info.ModTime(), file)
}

func bearerTokenPrefix(r *http.Request) string {
	if r == nil {
		return ""
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return ""
	}
	fields := strings.Fields(values[0])
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || len(fields[1]) < 12 {
		return ""
	}
	return fields[1][:12]
}

func validCLIPlatform(platform string) bool {
	parts := strings.Split(platform, "-")
	if len(parts) != 2 {
		return false
	}
	switch parts[0] {
	case "linux", "darwin", "windows", "freebsd", "openbsd", "netbsd", "dragonfly", "solaris":
	default:
		return false
	}
	switch parts[1] {
	case "amd64", "arm64", "386", "arm", "ppc64le", "riscv64", "s390x":
		return true
	default:
		return false
	}
}

func (s *Server) discoverPublicOrigins(r *http.Request) []string {
	origins := make([]string, 0, 1)
	seen := make(map[string]struct{})
	add := func(origin string) {
		if _, exists := seen[origin]; exists {
			return
		}
		seen[origin] = struct{}{}
		origins = append(origins, origin)
	}
	add(strings.TrimSuffix(s.buildPublicURL(r, ""), "/"))
	proto := "http"
	if s.requestIsHTTPS(r) {
		proto = "https"
	}
	for _, configured := range strings.FieldsFunc(os.Getenv("DOMAIN"), func(value rune) bool {
		return value == ',' || value == ' ' || value == '\n' || value == '\t'
	}) {
		if origin, ok := publicOrigin(configured, proto); ok {
			add(origin)
		}
	}
	if s.isTrustedProxy(r) {
		host := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0])
		forwardedProto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]))
		if forwardedProto != "http" && forwardedProto != "https" {
			forwardedProto = proto
		}
		if origin, ok := publicOrigin(host, forwardedProto); ok {
			add(origin)
		}
	}
	return origins
}

func publicOrigin(value, defaultProto string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return "", false
	}
	scheme := defaultProto
	host := value
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return "", false
		}
		scheme, host = parsed.Scheme, parsed.Host
	}
	if !validPublicHost(host) {
		return "", false
	}
	return scheme + "://" + host, true
}
