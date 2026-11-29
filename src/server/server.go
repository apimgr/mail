package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/apimgr/mail/src/common/api"
	"github.com/apimgr/mail/src/config"
	"github.com/apimgr/mail/src/database"
	"github.com/apimgr/mail/src/email"
	mailgraphql "github.com/apimgr/mail/src/graphql"
	i2pservice "github.com/apimgr/mail/src/i2p"
	"github.com/apimgr/mail/src/logger"
	"github.com/apimgr/mail/src/mailservice"
	"github.com/apimgr/mail/src/paths"
	"github.com/apimgr/mail/src/scheduler"
	torservice "github.com/apimgr/mail/src/tor"
)

// Server represents the HTTP server
type Server struct {
	cfg               *config.Config
	db                *database.DB
	mailer            *email.Mailer
	buildDate         string
	router            *chi.Mux
	httpServer        *http.Server
	serveErr          chan error
	shutdownRequested chan struct{}
	shutdownOnce      sync.Once
	pages             *pageRenderer
	contentWarnings   sync.Map
	cliCatalogMu      sync.Mutex
	cliCatalogDir     string
	cliCatalogStamp   string
	cliCatalog        map[string]map[string]string
	appPaths          *paths.Paths
	scheduler         *scheduler.Scheduler
	stats             *requestStats
	ipBlocksMu        sync.RWMutex
	temporaryIPBlocks map[string]database.IPBlockRecord
	apiAbuseMu        sync.Mutex
	apiAbuseAlerts    map[string]int64
	limiter           *rateLimiter
	rateLimitSecret   []byte
	trustedProxyMu    sync.Mutex
	trustedProxyDNS   []netip.Prefix
	trustedProxyUntil time.Time
	trustedProxyBusy  bool
	operatorTokenHash [32]byte
	contactFormMu     sync.Mutex
	contactFormNonces map[string]int64
	statsStop         chan struct{}
	statsDone         chan struct{}
	healthChecks      *healthCheckCache
	mailQueue         mailservice.QueueManager
	torManager        *torservice.Manager
	i2pManager        *i2pservice.Manager
	graphqlSchema     *mailgraphql.Schema
	startedAt         time.Time
}

var ipv6FallbackWarning sync.Once

func (s *Server) requestIsHTTPS(r *http.Request) bool {
	if s.isI2PRequest(r) {
		return false
	}
	if s.isTorRequest(r) {
		return true
	}
	if r.TLS != nil {
		return true
	}
	if !s.isTrustedProxy(r) {
		return false
	}
	proto := strings.ToLower(firstHeaderValue(r.Header.Get("X-Forwarded-Proto")))
	if proto == "" && strings.EqualFold(firstHeaderValue(r.Header.Get("X-Forwarded-Ssl")), "on") {
		proto = "https"
	}
	if proto == "" {
		proto = strings.ToLower(firstHeaderValue(r.Header.Get("X-Url-Scheme")))
	}
	if proto == "" && strings.EqualFold(firstHeaderValue(r.Header.Get("Front-End-Https")), "on") {
		proto = "https"
	}
	return proto == "https"
}

func (s *Server) isTorRequest(r *http.Request) bool {
	if s == nil || s.torManager == nil || r == nil {
		return false
	}
	onion := s.torManager.OnionAddress()
	if onion == "" {
		return false
	}
	host := strings.TrimSpace(r.Host)
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	return strings.EqualFold(strings.TrimSuffix(host, "."), onion)
}

func (s *Server) isI2PRequest(r *http.Request) bool {
	if s == nil || s.i2pManager == nil || r == nil {
		return false
	}
	address := s.i2pManager.Address()
	if address == "" {
		return false
	}
	host := strings.TrimSpace(r.Host)
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	return strings.EqualFold(strings.TrimSuffix(host, "."), address)
}

func (s *Server) isTrustedProxy(r *http.Request) bool {
	if s == nil || s.cfg == nil || r == nil {
		return false
	}
	return s.isTrustedProxyAddress(remotePeerAddress(r.RemoteAddr))
}

func (s *Server) isTrustedProxyAddress(peer netip.Addr) bool {
	if s == nil || s.cfg == nil {
		return false
	}
	if !peer.IsValid() {
		return false
	}
	peer = peer.Unmap()
	if alwaysTrustedProxy(peer) || listenNetworkContains(s.cfg.Server.Address, peer) {
		return true
	}
	for _, entry := range s.cfg.Server.TrustedProxies.Additional {
		if trustedProxyEntryContains(entry, peer) {
			return true
		}
	}
	for _, prefix := range s.trustedProxyDNSPrefixes() {
		if prefix.Contains(peer) {
			return true
		}
	}
	return false
}

func remotePeerAddress(remoteAddr string) netip.Addr {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = strings.Trim(remoteAddr, "[]")
	}
	peer, _ := netip.ParseAddr(host)
	return peer
}

func alwaysTrustedProxy(peer netip.Addr) bool {
	for _, value := range []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "169.254.0.0/16", "fe80::/10"} {
		if netip.MustParsePrefix(value).Contains(peer) {
			return true
		}
	}
	return false
}

func listenNetworkContains(listenAddress string, peer netip.Addr) bool {
	listenAddress = strings.TrimSpace(strings.Trim(listenAddress, "[]"))
	if host, _, err := net.SplitHostPort(listenAddress); err == nil {
		listenAddress = host
	}
	listen, err := netip.ParseAddr(listenAddress)
	if err != nil || listen.IsUnspecified() || listen.Is4In6() != peer.Is4In6() {
		return false
	}
	bits := 64
	if listen.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(listen, bits).Contains(peer)
}

func trustedProxyEntryContains(entry string, peer netip.Addr) bool {
	entry = strings.TrimSpace(entry)
	if prefix, err := netip.ParsePrefix(entry); err == nil {
		return prefix.Contains(peer)
	}
	if address, err := netip.ParseAddr(entry); err == nil {
		return address.Unmap() == peer
	}
	return false
}

func (s *Server) trustedProxyDNSPrefixes() []netip.Prefix {
	now := time.Now()
	s.trustedProxyMu.Lock()
	if now.Before(s.trustedProxyUntil) || s.trustedProxyBusy {
		entries := append([]netip.Prefix(nil), s.trustedProxyDNS...)
		s.trustedProxyMu.Unlock()
		return entries
	}
	s.trustedProxyBusy = true
	s.trustedProxyUntil = now.Add(5 * time.Minute)
	entries := append([]netip.Prefix(nil), s.trustedProxyDNS...)
	s.trustedProxyMu.Unlock()
	go s.refreshTrustedProxyDNS(context.Background())
	return entries
}

func (s *Server) refreshTrustedProxyDNS(ctx context.Context) {
	entries := make([]netip.Prefix, 0)
	for _, entry := range s.cfg.Server.TrustedProxies.Additional {
		entry = strings.TrimSpace(entry)
		if _, err := netip.ParsePrefix(entry); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(entry); err == nil {
			continue
		}
		lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addresses, err := net.DefaultResolver.LookupNetIP(lookupCtx, "ip", entry)
		cancel()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			address = address.Unmap()
			bits := 128
			if address.Is4() {
				bits = 32
			}
			entries = append(entries, netip.PrefixFrom(address, bits))
		}
	}
	s.trustedProxyMu.Lock()
	s.trustedProxyDNS = entries
	s.trustedProxyBusy = false
	s.trustedProxyMu.Unlock()
}

// New creates a new server instance
func New(cfg *config.Config, db *database.DB, buildDates ...string) *Server {
	buildDate := "unknown"
	if len(buildDates) > 0 && strings.TrimSpace(buildDates[0]) != "" {
		buildDate = strings.TrimSpace(buildDates[0])
	}
	s := &Server{
		cfg:               cfg,
		db:                db,
		buildDate:         buildDate,
		router:            chi.NewRouter(),
		pages:             newPageRenderer(),
		shutdownRequested: make(chan struct{}),
		appPaths:          paths.GetDefaultPaths(),
		stats:             newRequestStats(database.RequestStats{Hourly: make(map[int64]int64)}),
		healthChecks:      newHealthCheckCache(),
		mailQueue:         mailservice.PostfixQueue{},
		limiter:           newRateLimiter(nil),
		temporaryIPBlocks: make(map[string]database.IPBlockRecord),
	}
	s.rateLimitSecret = make([]byte, 32)
	if _, err := rand.Read(s.rateLimitSecret); err != nil {
		log.Printf("[ERROR] Unable to initialize in-memory rate-limit key: %v", err)
		s.rateLimitSecret = nil
	}
	if cfg != nil {
		s.operatorTokenHash = sha256.Sum256([]byte(cfg.Server.Token))
	}
	var graphqlErr error
	s.graphqlSchema, graphqlErr = mailgraphql.NewSchema(db, s.mailQueue)
	if graphqlErr != nil {
		log.Printf("GraphQL schema initialization failed: %v", graphqlErr)
	}
	if db != nil && db.ServerDB != nil {
		secret, err := db.GeneratedSecret(context.Background(), "installation_secret")
		if err != nil {
			log.Printf("[WARN] Unable to load installation secret for rate-limit keys: %v", err)
		} else {
			s.rateLimitSecret = secret
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		initial, err := db.LoadRequestStats(ctx, time.Now())
		cancel()
		if err != nil {
			log.Printf("[WARN] Failed to load aggregate request stats: %v", err)
		} else {
			s.stats = newRequestStats(initial)
		}
		limits, err := db.LoadRateLimits(context.Background())
		if err != nil {
			log.Printf("[WARN] Failed to load rate-limit counters; using in-process counters: %v", err)
		} else {
			s.limiter = newRateLimiter(limits)
		}
		blocks, err := db.LoadIPBlocks(context.Background(), time.Now())
		if err != nil {
			log.Printf("[WARN] Failed to load temporary IP blocks: %v", err)
		} else {
			for _, block := range blocks {
				s.temporaryIPBlocks[block.IP] = block
			}
		}
	}
	s.refreshHealthChecks()

	// Setup middleware per AI.md PART 16
	s.setupMiddleware()

	// Setup routes
	s.setupRoutes()
	s.cliVersions()
	if cfg != nil {
		s.torManager = torservice.New(cfg.Server.Tor, s.appPaths, s.Handler())
		s.i2pManager = i2pservice.New(cfg.Server.I2P, s.appPaths, s.Handler())
	}

	return s
}

func (s *Server) SetScheduler(value *scheduler.Scheduler) {
	s.scheduler = value
	if value != nil && s.torManager != nil && s.torManager.HasBinary() {
		if err := value.SetTorHealthHandler(func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			status := s.torManager.Status()
			if status.Running && (!s.cfg.Server.Tor.UseNetwork || status.CircuitEstablished) {
				return nil
			}
			return s.torManager.RestartContext(ctx)
		}); err != nil {
			logger.Warnf("Unable to register Tor health task: %v", err)
		}
	}
	if value != nil && s.cfg != nil && s.cfg.Server.I2P.Enabled && s.i2pManager != nil {
		if err := value.SetI2PHealthHandler(func(context.Context) error {
			status := s.i2pManager.Status()
			switch status.State {
			case "error", "no_provider":
				s.i2pManager.Restart()
			}
			return nil
		}); err != nil {
			logger.Warnf("Unable to register I2P health task: %v", err)
		}
	}
	s.refreshHealthChecks()
}

// SetMailer provides the configured mail transport to public contact flows.
func (s *Server) SetMailer(value *email.Mailer) { s.mailer = value }

func (s *Server) WaitTorAddress(ctx context.Context) string {
	if s == nil || s.torManager == nil {
		return ""
	}
	return s.torManager.WaitOnionAddress(ctx)
}

func (s *Server) WaitI2PAddress(ctx context.Context) string {
	if s == nil || s.i2pManager == nil {
		return ""
	}
	return s.i2pManager.WaitAddress(ctx)
}

func (s *Server) refreshHealthChecks() {
	schedRunning := s.scheduler != nil && s.scheduler.IsRunning()
	s.healthChecks.store(probeHealthChecks(s.db, s.appPaths, schedRunning))
}

// Handler returns the server router with outer request statistics enabled.
func (s *Server) Handler() http.Handler {
	return s.requestStatsMiddleware(s.router)
}

// setupMiddleware configures middleware stack
// URL normalization is first in the router middleware chain.
func (s *Server) setupMiddleware() {
	s.router.Use(s.basePathMiddleware)
	s.router.Use(s.onionLocationMiddleware)
	s.router.Use(s.urlNormalizeMiddleware)
	s.router.Use(middleware.RequestID)
	s.router.Use(pathSecurityMiddleware)
	s.router.Use(middleware.ClientIPFromRemoteAddr)
	s.router.Use(securityHeadersMiddleware)
	s.router.Use(s.corsMiddleware)
	s.router.Use(s.allowlistMiddleware)
	s.router.Use(s.ipBlockMiddleware)
	s.router.Use(s.rateLimitMiddleware)
	s.router.Use(s.csrfMiddleware)
	s.router.Use(s.requestLoggingMiddleware)
	s.router.Use(middleware.Recoverer)
	s.router.Use(middleware.Timeout(60 * time.Second))
}

func (s *Server) basePathMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := s.requestBasePath(r)
		r = r.WithContext(context.WithValue(r.Context(), basePathContextKey{}, prefix))
		if prefix != "" && (r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/")) {
			r = r.Clone(r.Context())
			requestURL := *r.URL
			requestURL.Path = strings.TrimPrefix(requestURL.Path, prefix)
			if requestURL.Path == "" {
				requestURL.Path = "/"
			}
			requestURL.RawPath = ""
			r.URL = &requestURL
		}
		next.ServeHTTP(&basePathWriter{ResponseWriter: w, prefix: prefix}, r)
	})
}

type basePathContextKey struct{}

type basePathWriter struct {
	http.ResponseWriter
	prefix string
	wrote  bool
}

func (w *basePathWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *basePathWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.wrote = true
	location := w.Header().Get("Location")
	if strings.HasPrefix(location, "/") && !strings.HasPrefix(location, "//") {
		w.Header().Set("Location", prefixURLPath(w.prefix, location))
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *basePathWriter) Write(data []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}

func (s *Server) onionLocationMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.isTorRequest(r) || s.cfg == nil || s.torManager == nil || !s.cfg.Server.Tor.Expose {
			next.ServeHTTP(w, r)
			return
		}
		address := s.torManager.OnionAddress()
		if address == "" || !topLevelHTMLNavigation(r) {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(&onionLocationWriter{ResponseWriter: w, onionURL: buildOnionURL(r, address, s.requestBasePath(r))}, r)
	})
}

func buildOnionURL(r *http.Request, address string, basePaths ...string) string {
	basePath := ""
	if len(basePaths) > 0 {
		basePath = basePaths[0]
	}
	rawPath := r.URL.RawPath
	if rawPath != "" {
		rawPath = prefixURLPath(basePath, rawPath)
	}
	return (&url.URL{Scheme: "http", Host: address, Path: prefixURLPath(basePath, r.URL.Path), RawPath: rawPath, RawQuery: r.URL.RawQuery}).String()
}

func topLevelHTMLNavigation(r *http.Request) bool {
	return r.Method == http.MethodGet &&
		strings.EqualFold(r.Header.Get("Sec-Fetch-Mode"), "navigate") &&
		strings.EqualFold(r.Header.Get("Sec-Fetch-Dest"), "document") &&
		strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
}

type onionLocationWriter struct {
	http.ResponseWriter
	onionURL string
	wrote    bool
}

func (w *onionLocationWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *onionLocationWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.wrote = true
	if status >= http.StatusOK && status < http.StatusMultipleChoices &&
		strings.HasPrefix(strings.ToLower(w.Header().Get("Content-Type")), "text/html") {
		w.Header().Set("Onion-Location", w.onionURL)
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *onionLocationWriter) Write(data []byte) (int, error) {
	if !w.wrote {
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", http.DetectContentType(data))
		}
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}

func (s *Server) urlNormalizeMiddleware(next http.Handler) http.Handler {
	normalized := urlNormalizeMiddleware(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == api.APIBasePath() && r.Method == http.MethodGet {
			s.handleAutodiscover(w, r)
			return
		}
		if r.URL.Path == "/debug" || strings.HasPrefix(r.URL.Path, "/debug/") {
			if s.cfg == nil || !s.cfg.Server.Debug {
				securityHeadersMiddleware(http.HandlerFunc(s.handleNotFound)).ServeHTTP(w, r)
				return
			}
			securityHeadersMiddleware(s.requireOperatorToken(normalized)).ServeHTTP(w, r)
			return
		}
		normalized.ServeHTTP(w, r)
	})
}

func urlNormalizeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath := r.URL.Path
		if requestPath == "/" || !strings.HasSuffix(requestPath, "/") {
			next.ServeHTTP(w, r)
			return
		}
		canonical := strings.TrimRight(requestPath, "/")
		lastSegment := canonical[strings.LastIndex(canonical, "/")+1:]
		if strings.Contains(lastSegment, ".") {
			next.ServeHTTP(w, r)
			return
		}
		if canonical == "" {
			canonical = "/"
		}
		if r.URL.RawQuery != "" {
			canonical += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, canonical, http.StatusMovedPermanently)
	})
}

func (s *Server) requestLoggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		response := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(response, r)
		status := response.Status()
		if status == 0 {
			status = http.StatusOK
		}
		if isSuccessfulHealthCheck(r.URL.Path, status) {
			return
		}
		remoteIP := r.RemoteAddr
		if s.isTorRequest(r) {
			remoteIP = s.requestIP(r)
		} else if s.isI2PRequest(r) {
			remoteIP = "i2p"
		} else if host, _, err := net.SplitHostPort(remoteIP); err == nil {
			remoteIP = host
		}
		requestURL := redactedLogURL(r.URL).RequestURI()
		tlsVersion := ""
		if r.TLS != nil {
			tlsVersion = tlsVersionName(r.TLS.Version)
		}
		logger.AccessRequest(logger.AccessRecord{
			IP: remoteIP, Method: r.Method, Path: requestURL, Status: status, Bytes: response.BytesWritten(),
			UserAgent: r.UserAgent(), Referer: r.Referer(), Host: r.Host, Protocol: r.Proto,
			TLSVersion: tlsVersion, RequestID: middleware.GetReqID(r.Context()), Latency: time.Since(started), Time: started,
		})
		if status >= http.StatusInternalServerError || (isHealthCheckPath(r.URL.Path) && !isSuccessfulHealthCheck(r.URL.Path, status)) {
			logger.Errorf("HTTP request failed: %s %s status=%d bytes=%d duration=%s", r.Method, requestURL, status, response.BytesWritten(), time.Since(started).Round(time.Millisecond))
		}
	})
}

func tlsVersionName(version uint16) string {
	switch version {
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	default:
		return ""
	}
}

func isSuccessfulHealthCheck(path string, status int) bool {
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return false
	}
	return isHealthCheckPath(path)
}

func isHealthCheckPath(path string) bool {
	return path == "/healthz" || path == "/api/healthz" || strings.HasSuffix(path, "/server/healthz") || strings.HasSuffix(path, "/server/healthz.txt")
}

func redactedLogURL(source *url.URL) *url.URL {
	redacted := *source
	values, err := url.ParseQuery(source.RawQuery)
	if err != nil {
		redacted.RawQuery = ""
		return &redacted
	}
	for key := range values {
		switch strings.ToLower(key) {
		case "token", "session", "code", "key", "password", "secret", "auth", "pwd", "api_key", "apikey", "access_token", "refresh_token":
			values.Del(key)
		}
	}
	redacted.RawQuery = values.Encode()
	return &redacted
}

func pathSecurityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.RawPath
		if raw == "" {
			raw = r.URL.Path
		}
		if strings.Contains(r.URL.Path, "..") || strings.Contains(raw, "..") || strings.Contains(strings.ToLower(raw), "%2e") {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		cleaned := path.Clean("/" + strings.TrimLeft(r.URL.Path, "/"))
		if cleaned != "/" && r.URL.Path != cleaned {
			if r.URL.RawQuery != "" {
				cleaned += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, cleaned, http.StatusMovedPermanently)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("X-Permitted-Cross-Domain-Policies", "none")
		w.Header().Set("Origin-Agent-Cluster", "?1")
		w.Header().Set("Permissions-Policy", "accelerometer=(), attribution-reporting=(), browsing-topics=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), hid=(), idle-detection=(), magnetometer=(), microphone=(), midi=(), screen-wake-lock=(), serial=(), usb=(), xr-spatial-tracking=(), autoplay=(self), encrypted-media=(self), fullscreen=(self), payment=(self), picture-in-picture=(self), publickey-credentials-get=(self), storage-access=(self)")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'self'")
		next.ServeHTTP(w, r)
	})
}

// setupRoutes configures all HTTP routes
// Per AI.md PART 14: All API routes must be versioned
func (s *Server) setupRoutes() {
	s.registerPages()
	s.router.Handle("/server/tor/*", http.HandlerFunc(s.handleTorControl))
	s.router.Get("/api/autodiscover", s.handleAutodiscover)
	s.router.Get("/cli/binaries/{binary}", s.handleCLIBinaryDownload)
	s.router.Handle("/.well-known/*", http.HandlerFunc(s.handleWellKnown))
	s.router.Handle("/robots.txt", http.HandlerFunc(s.handleRobots))
	s.router.Handle("/sitemap.xml", http.HandlerFunc(s.handleSitemap))
	s.router.Handle("/feed.xml", http.HandlerFunc(s.handleFeed))
	s.router.Handle("/rss.xml", http.HandlerFunc(s.handleFeed))
	s.router.Handle("/llms.txt", http.HandlerFunc(s.handleLLMS))
	if s.cfg.Server.Healthz.Root.Enabled {
		s.router.Get("/healthz", s.handleHealthPage)
	}

	// API v1 routes
	apiRoutes := s.apiRouteRegistry()
	s.router.Route(api.APIBasePath(), func(r chi.Router) {
		for _, route := range apiRoutes {
			path := strings.TrimPrefix(routeMountPath(route.Path), api.APIBasePath())
			s.mountAPIRoute(r, route, path)
		}
	})
	for _, route := range apiRoutes {
		for _, alias := range route.Aliases {
			s.mountAPIRoute(s.router, route, alias)
		}
	}
	s.registerDebugRoutes(s.router)
}

func (s *Server) handleServices(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": mailservice.Inspect()})
}

func (s *Server) handleService(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	name := chi.URLParam(r, "service")
	component, err := mailservice.InspectOne(name)
	if err == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": component})
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND", "message": "Service not found"})
}

func (s *Server) handleServiceAction(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	name := chi.URLParam(r, "service")
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request mailServiceOperationRequest
	if err := decoder.Decode(&request); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeJSON(w, http.StatusBadRequest, mailUserError("VALIDATION_FAILED", "Invalid service operation request"))
		return
	}
	action := strings.TrimSpace(request.Operation)
	switch action {
	case "start", "stop", "restart", "reload":
	default:
		writeJSON(w, http.StatusBadRequest, mailUserError("VALIDATION_FAILED", "Unsupported service operation"))
		return
	}
	component, err := mailservice.Operate(r.Context(), name, action)
	if err != nil {
		s.auditRequest(r, "mail.service.operation", "operator", map[string]any{"service": name, "action": action, "success": false})
		switch {
		case errors.Is(err, mailservice.ErrServiceNotFound):
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND", "message": "Service not found"})
		case errors.Is(err, mailservice.ErrServiceMissing):
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "CONFLICT", "message": "Service is not installed"})
		case errors.Is(err, mailservice.ErrManagerMissing):
			writeJSON(w, http.StatusNotImplemented, map[string]any{"ok": false, "error": "NOT_IMPLEMENTED", "message": "Service control is unavailable on this host"})
		default:
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "SERVICE_OPERATION_FAILED", "message": "The service operation failed"})
		}
		return
	}
	s.auditRequest(r, "mail.service.operation", "operator", map[string]any{"service": name, "action": action, "success": true})
	writeJSON(w, http.StatusOK, apiDataResponse[mailServiceOperationResponse]{
		OK: true, Data: mailServiceOperationResponse{Operation: action, Service: component},
	})
}

func (s *Server) requestIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if strings.HasPrefix(r.RemoteAddr, "tor:") {
		return r.RemoteAddr
	}
	address := s.resolveClientIP(r)
	if !address.IsValid() {
		return ""
	}
	return address.String()
}

// Start starts the HTTP server
// Per AI.md PART 8: Server Startup Sequence Phase 6, step 18
func (s *Server) Start() error {
	if s.startedAt.IsZero() {
		s.startedAt = time.Now()
	}
	addr := net.JoinHostPort(strings.Trim(s.cfg.Server.Address, "[]"), fmt.Sprint(s.cfg.Server.Port))
	s.httpServer = &http.Server{
		Addr:    addr,
		Handler: s.Handler(),

		// Timeouts per AI.md best practices
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
	}

	listener, err := CreateListener(s.cfg.Server.Address, s.cfg.Server.Port)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}
	return s.StartWithListener(listener)
}

// StartWithListener serves on a socket bound during privileged initialization.
func (s *Server) StartWithListener(listener net.Listener) error {
	if s.startedAt.IsZero() {
		s.startedAt = time.Now()
	}
	if listener == nil {
		return fmt.Errorf("listener is required")
	}
	if s.httpServer == nil {
		s.httpServer = &http.Server{
			Handler:           s.Handler(),
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			ReadHeaderTimeout: 10 * time.Second,
		}
	}
	s.serveErr = make(chan error, 1)
	s.startRequestStatsFlusher()
	go func() {
		log.Printf("[INFO] Listening on %s", listener.Addr())
		if err := s.httpServer.Serve(listener); err != nil && err != http.ErrServerClosed {
			s.serveErr <- err
		}
	}()
	if s.torManager != nil {
		s.torManager.Start()
	}
	if s.i2pManager != nil {
		s.i2pManager.Start()
	}
	return nil
}

// Shutdown gracefully stops the server
// Per AI.md PART 8: Graceful shutdown on SIGTERM/SIGINT
func (s *Server) Shutdown(ctx context.Context) error {
	log.Println("[INFO] Shutting down HTTP server...")
	if s.httpServer != nil {
		if err := s.httpServer.Shutdown(ctx); err != nil {
			return fmt.Errorf("HTTP server shutdown failed: %w", err)
		}
	}
	s.stopRequestStatsFlusher(ctx)
	if s.torManager != nil {
		if err := s.torManager.Close(); err != nil {
			return fmt.Errorf("tor shutdown failed: %w", err)
		}
	}
	if s.i2pManager != nil {
		if err := s.i2pManager.Close(); err != nil {
			return fmt.Errorf("i2p shutdown failed: %w", err)
		}
	}

	log.Println("[INFO] HTTP server stopped")
	return nil
}

// RequestShutdown asks WaitForShutdown to perform its normal graceful shutdown.
func (s *Server) RequestShutdown() {
	s.shutdownOnce.Do(func() { close(s.shutdownRequested) })
}

func (s *Server) startRequestStatsFlusher() {
	if s.db == nil || s.db.ServerDB == nil || s.statsStop != nil {
		return
	}
	s.statsStop = make(chan struct{})
	s.statsDone = make(chan struct{})
	go func() {
		defer close(s.statsDone)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				s.refreshHealthChecks()
				s.flushRequestStats(context.Background())
				s.flushRateLimits()
			case <-s.statsStop:
				s.flushRequestStats(context.Background())
				s.flushRateLimits()
				return
			}
		}
	}()
}

func (s *Server) stopRequestStatsFlusher(ctx context.Context) {
	if s.statsStop == nil {
		return
	}
	close(s.statsStop)
	select {
	case <-s.statsDone:
		s.statsStop = nil
		s.statsDone = nil
	case <-ctx.Done():
		log.Printf("[WARN] Timed out waiting for aggregate request stats flush")
	}
}

// WaitForShutdown blocks until shutdown signal received
// Per AI.md PART 8: Register signal handlers (step 19)
func (s *Server) WaitForShutdown() {
	quit := make(chan os.Signal, 8)
	defer signal.Stop(quit)

	// Shutdown signals and operational signals are handled in one process-owned
	// subscription so status requests and log rotation never terminate the server.
	signals := append(shutdownSignals(), operationalSignals()...)
	signal.Notify(quit, signals...)
	ignored := ignoredSignals()
	if len(ignored) > 0 {
		signal.Ignore(ignored...)
	}

	for {
		select {
		case sig := <-quit:
			switch operationalSignalAction(sig) {
			case "reopen":
				if err := logger.Reopen(); err != nil {
					logger.Warnf("SIGUSR1 log reopen failed: %v", err)
				} else {
					logger.Info("SIGUSR1 received; log files reopened")
				}
				continue
			case "status":
				s.dumpStatus()
				continue
			}
			log.Printf("[INFO] Received signal: %v", sig)
			goto shutdown
		case <-s.shutdownRequested:
			log.Printf("[INFO] Graceful shutdown requested by the application")
			goto shutdown
		case err := <-s.serveErr:
			log.Printf("[ERROR] HTTP server error: %v", err)
			goto shutdown
		}
	}

shutdown:
	// Graceful shutdown with 30 second timeout
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := s.Shutdown(ctx); err != nil {
		log.Printf("[ERROR] Server shutdown error: %v", err)
	}
}

func (s *Server) dumpStatus() {
	now := time.Now()
	startedAt := s.startedAt
	if startedAt.IsZero() {
		startedAt = now
	}
	fields := map[string]interface{}{
		"uptime_seconds":  now.Sub(startedAt).Seconds(),
		"goroutines":      runtime.NumGoroutine(),
		"active_requests": int64(0),
		"requests_total":  int64(0),
	}
	if s.httpServer != nil {
		fields["listen_address"] = s.httpServer.Addr
	}
	if s.cfg != nil {
		fields["mode"] = s.cfg.Server.Mode
	}
	if s.stats != nil {
		stats := s.stats.snapshot(now)
		fields["active_requests"] = stats.ActiveConns
		fields["requests_total"] = stats.RequestsTotal
	}
	logger.InfoFields("Status snapshot", fields)
}

// Run starts the server and blocks until shutdown
// This is the main entry point for running the server
func (s *Server) Run() error {
	if err := s.Start(); err != nil {
		return err
	}

	s.WaitForShutdown()
	return nil
}

// Listener returns a TCP listener for the configured address
// Per AI.md PART 8: For privileged port binding before privilege drop
func CreateListener(address string, port int) (net.Listener, error) {
	address = strings.TrimSpace(strings.Trim(address, "[]"))
	parsed, err := netip.ParseAddr(address)
	if err != nil || !parsed.IsValid() {
		return nil, fmt.Errorf("listen address %q must be an IP address", address)
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("listen port %d is outside 1-65535", port)
	}
	addr := net.JoinHostPort(parsed.String(), fmt.Sprint(port))
	listener, err := net.Listen("tcp", addr)
	if err == nil {
		return listener, nil
	}
	if parsed.Is6() && parsed.IsUnspecified() {
		probe, probeErr := net.Listen("tcp6", "[::1]:0")
		if probeErr != nil {
			fallback, fallbackErr := net.Listen("tcp4", net.JoinHostPort("0.0.0.0", fmt.Sprint(port)))
			if fallbackErr == nil {
				ipv6FallbackWarning.Do(func() {
					log.Printf("[WARN] IPv6 is unavailable; listening on 0.0.0.0:%d instead", port)
				})
				return fallback, nil
			}
		}
		if probe != nil {
			_ = probe.Close()
		}
	}
	return nil, fmt.Errorf("listen on %s: %w", addr, err)
}
