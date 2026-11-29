package server

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/mail/src/common/api"
	"github.com/apimgr/mail/src/common/security"
	"golang.org/x/net/publicsuffix"
)

var publicHostname = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$`)

const publicProjectName = "mail"

func (s *Server) buildPublicURL(r *http.Request, path string) string {
	basePath := s.requestBasePath(r)
	if s.isI2PRequest(r) {
		if address := s.i2pManager.Address(); address != "" {
			return "http://" + address + prefixURLPath(basePath, path)
		}
	}
	if s.isTorRequest(r) {
		if onion := s.torManager.OnionAddress(); onion != "" {
			return "http://" + onion + prefixURLPath(basePath, path)
		}
	}
	host := ""
	if s.isTrustedProxy(r) {
		for _, header := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			if forwarded := firstHeaderValue(r.Header.Get(header)); validPublicHost(forwarded) && !isLoopbackHostname(hostnameOnly(forwarded)) && s.allowedPublicHost(forwarded) {
				host = forwarded
				break
			}
		}
	}
	if host == "" {
		candidate := strings.TrimSpace(r.Host)
		if validPublicHost(candidate) && !isLoopbackHostname(hostnameOnly(candidate)) && s.allowedPublicHost(candidate) {
			host = candidate
		}
	}
	if host == "" {
		host = s.configuredPublicHost()
	}
	if host == "" {
		return ""
	}
	proto := "http"
	if s.requestIsHTTPS(r) {
		proto = "https"
	}
	trustedProxy := s.isTrustedProxy(r)
	port := forwardedPort(r, trustedProxy)
	if port == "" {
		port = hostPort(host)
	}
	if port == "" && !trustedProxy && s.cfg != nil && s.cfg.Server.Port > 0 {
		port = strconv.Itoa(s.cfg.Server.Port)
	}
	if port != "" {
		host = hostWithoutPort(host)
		if !isDefaultURLPort(proto, port) {
			host = net.JoinHostPort(strings.Trim(host, "[]"), port)
			if strings.Contains(host, "::") {
				host = "[" + strings.Trim(host, "[]") + "]:" + port
			}
		}
	} else if hostPort := hostPort(host); hostPort != "" && isDefaultURLPort(proto, hostPort) {
		host = hostWithoutPort(host)
	}
	if address, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && address.Is6() && !strings.HasPrefix(host, "[") {
		host = "[" + address.String() + "]"
	}
	return proto + "://" + host + prefixURLPath(basePath, path)
}

func (s *Server) requestBasePath(r *http.Request) string {
	if r != nil {
		if prefix, ok := r.Context().Value(basePathContextKey{}).(string); ok {
			return prefix
		}
	}
	if s.isTorRequest(r) || s.isI2PRequest(r) {
		if s.cfg != nil {
			return normalizeRequestBasePath(s.cfg.Server.BaseURL)
		}
		return ""
	}
	if s.isTrustedProxy(r) {
		for _, header := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
			if value := normalizeRequestBasePath(firstHeaderValue(r.Header.Get(header))); value != "" {
				return value
			}
		}
	}
	if s.cfg != nil {
		return normalizeRequestBasePath(s.cfg.Server.BaseURL)
	}
	return ""
}

func normalizeRequestBasePath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || value == "/" || !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "?#\\%") {
		return ""
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "." || segment == ".." {
			return ""
		}
	}
	cleaned := path.Clean(value)
	if cleaned == "/" || cleaned == "." {
		return ""
	}
	return cleaned
}

func prefixURLPath(prefix, target string) string {
	if prefix == "" || target == "" || !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
		return target
	}
	pathPart, suffix := target, ""
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		pathPart, suffix = target[:i], target[i:]
	}
	if pathPart == prefix || strings.HasPrefix(pathPart, prefix+"/") {
		return pathPart + suffix
	}
	return prefix + pathPart + suffix
}

func firstHeaderValue(value string) string {
	if first, _, ok := strings.Cut(value, ","); ok {
		value = first
	}
	return strings.TrimSpace(value)
}

func (s *Server) configuredPublicHost() string {
	for _, candidate := range strings.Split(os.Getenv("DOMAIN"), ",") {
		candidate = strings.TrimSpace(candidate)
		if s.validConfiguredHostname(candidate) && !isOverlayHost(candidate) {
			return candidate
		}
	}
	for _, candidate := range hostnameCandidates() {
		if s.validConfiguredHostname(candidate) && !isLoopbackHostname(candidate) && !isOverlayHost(candidate) {
			return candidate
		}
	}
	return globalInterfaceAddress()
}

func (s *Server) validConfiguredHostname(value string) bool {
	if !validPublicHost(value) || net.ParseIP(hostnameOnly(value)) != nil || isOverlayHost(value) {
		return false
	}
	name := strings.ToLower(strings.TrimSuffix(hostnameOnly(value), "."))
	development := s.cfg != nil && (strings.EqualFold(s.cfg.Server.Mode, "development") || strings.EqualFold(s.cfg.Server.Mode, "debug"))
	if name == "localhost" {
		return development
	}
	if !strings.Contains(name, ".") {
		return false
	}
	for _, suffix := range []string{"localhost", "test", "example", "invalid", "local", "lan", "internal", "home", "localdomain", "home.arpa", "intranet", "corp", "private"} {
		if name == suffix || strings.HasSuffix(name, "."+suffix) {
			return development
		}
	}
	if strings.HasSuffix(name, "."+publicProjectName) {
		return development
	}
	suffix, icann := publicsuffix.PublicSuffix(name)
	if !development && !icann {
		return false
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(name)
	return err == nil && suffix != ""
}

func hostnameCandidates() []string {
	hostname, _ := os.Hostname()
	return []string{hostname, os.Getenv("HOSTNAME")}
}

func globalInterfaceAddress() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil {
				continue
			}
			ip := prefix.Addr()
			if ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !ip.IsMulticast() {
				return ip.String()
			}
		}
	}
	return ""
}

func (s *Server) allowedPublicHost(candidate string) bool {
	domain := strings.ToLower(strings.TrimSuffix(hostnameOnly(candidate), "."))
	configured := strings.FieldsFunc(os.Getenv("DOMAIN"), func(r rune) bool { return r == ',' })
	if len(configured) == 0 {
		return true
	}
	for _, value := range configured {
		value = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
		if domain == value {
			return true
		}
		if wildcard := inferredWildcard(configured); wildcard != "" && strings.HasSuffix(domain, strings.TrimPrefix(wildcard, "*")) {
			return true
		}
	}
	return false
}

func inferredWildcard(domains []string) string {
	if len(domains) < 2 {
		return ""
	}
	base := ""
	for _, value := range domains {
		value = strings.ToLower(strings.TrimSpace(value))
		baseDomain, err := publicsuffix.EffectiveTLDPlusOne(value)
		if err != nil {
			return ""
		}
		if base == "" {
			base = baseDomain
		} else if base != baseDomain {
			return ""
		}
	}
	if base == "" {
		return ""
	}
	return "*." + base
}

func isOverlayHost(value string) bool {
	value = strings.ToLower(strings.TrimSuffix(hostnameOnly(value), "."))
	return strings.HasSuffix(value, ".onion") || strings.HasSuffix(value, ".i2p") || strings.HasSuffix(value, ".exit")
}

func isLoopbackHostname(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "localhost" {
		return true
	}
	if parsed, err := netip.ParseAddr(value); err == nil {
		return parsed.IsLoopback()
	}
	return false
}

func hostnameOnly(value string) string {
	if host, _, err := net.SplitHostPort(value); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(value, "[]")
}

func hostPort(value string) string {
	_, port, err := net.SplitHostPort(value)
	if err != nil {
		return ""
	}
	return port
}

func hostWithoutPort(value string) string {
	host, _, err := net.SplitHostPort(value)
	if err == nil {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return value
}

func forwardedPort(r *http.Request, trusted bool) string {
	if !trusted {
		return ""
	}
	for _, header := range []string{"X-Forwarded-Port", "X-Real-Port"} {
		port := firstHeaderValue(r.Header.Get(header))
		if n, err := strconv.Atoi(port); err == nil && n > 0 && n <= 65535 {
			return strconv.Itoa(n)
		}
	}
	return ""
}

func isDefaultURLPort(proto, port string) bool {
	return proto == "http" && port == "80" || proto == "https" && port == "443"
}

func validPublicHost(host string) bool {
	if host == "" || strings.ContainsAny(host, "\r\n/@\\") {
		return false
	}
	u, err := url.Parse("//" + host)
	if err != nil || u.Host != host || u.User != nil || u.Hostname() == "" {
		return false
	}
	if port := u.Port(); port != "" {
		if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 {
			return false
		}
	}
	name := strings.TrimSuffix(u.Hostname(), ".")
	if net.ParseIP(name) != nil {
		return true
	}
	if len(name) > 253 || !publicHostname.MatchString(name) {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}

func (s *Server) handleWellKnown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body string
	contentType := "text/plain; charset=utf-8"
	switch r.URL.Path {
	case "/.well-known/security.txt":
		overlayRequest := s.isTorRequest(r) || s.isI2PRequest(r)
		if !overlayRequest {
			if reportURL := s.securityReportURL(); reportURL != "" {
				body += "Contact: " + reportURL + "\n"
			}
		}
		if s.contactFormEnabled() {
			if securityID, err := s.securityID(r.Context(), time.Now().UTC()); err == nil {
				body += "Contact: " + s.buildPublicURL(r, "/server/contact?security_id="+securityID) + "\n"
			}
		}
		if email := s.publicSecurityEmail(r); email != "" {
			body += "Contact: mailto:" + email + "\n"
		}
		if _, ok := s.pgpFingerprint(r.Context()); ok {
			body += "Encryption: " + s.buildPublicURL(r, "/.well-known/pgp-key.asc") + "\n"
		}
		body += "Expires: " + time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339) + "\nPolicy: " + s.buildPublicURL(r, "/server/security/policy") + "\n"
		if !overlayRequest {
			body += "Preferred-Languages: en, es, fr, de, it, ar\n"
		}
	case "/.well-known/pgp-key.asc":
		_, ok := s.pgpFingerprint(r.Context())
		if !ok {
			s.handleNotFound(w, r)
			return
		}
		key, ok := s.readPGPPublicKey()
		if !ok {
			s.handleNotFound(w, r)
			return
		}
		writePublicResource(w, r, "application/pgp-keys; charset=utf-8", string(key))
		return
	case "/.well-known/llms.txt":
		s.writeLLMS(w, r)
		return
	default:
		s.handleNotFound(w, r)
		return
	}
	writePublicResource(w, r, contentType, body)
}

func (s *Server) handleRobots(w http.ResponseWriter, r *http.Request) {
	var body strings.Builder
	body.WriteString("User-agent: *\n")
	for _, rule := range s.robotAllowRules() {
		fmt.Fprintf(&body, "Allow: %s\n", rule)
	}
	for _, rule := range s.cfg.Web.Robots.Deny {
		if validRobotPath(rule) {
			fmt.Fprintf(&body, "Disallow: %s\n", rule)
		}
	}
	fmt.Fprintf(&body, "Sitemap: %s\n", s.buildPublicURL(r, "/sitemap.xml"))
	writePublicResource(w, r, "text/plain; charset=utf-8", body.String())
}

func (s *Server) readPGPPublicKey() ([]byte, bool) {
	if s.appPaths == nil || strings.TrimSpace(s.appPaths.Config) == "" {
		return nil, false
	}
	key, err := os.ReadFile(filepath.Join(s.appPaths.Config, "security", "pgp.pub.asc"))
	return key, err == nil && len(bytes.TrimSpace(key)) > 0
}

func (s *Server) pgpFingerprint(ctx context.Context) (string, bool) {
	key, ok := s.readPGPPublicKey()
	if !ok {
		return "", false
	}
	fingerprint, err := security.PGPFingerprint(key)
	if err != nil || s.db == nil {
		return "", false
	}
	metadata, err := s.db.GetPGPKeyMetadata(ctx)
	if err != nil || metadata.Revoked || metadata.Fingerprint != fingerprint || !metadata.ExpiresAt.After(time.Now().UTC()) {
		return "", false
	}
	return fingerprint, true
}

func (s *Server) securityReportURL() string {
	return strings.TrimSpace(s.cfg.Web.Security.ReportURL)
}

func (s *Server) contactFormEnabled() bool {
	return s.cfg.Server.Pages.Contact.Enabled == nil || *s.cfg.Server.Pages.Contact.Enabled
}

func (s *Server) publicSecurityEmail(r *http.Request) string {
	if s.isI2PRequest(r) {
		return ""
	}
	if s.isTorRequest(r) {
		value := strings.TrimSpace(s.cfg.Server.Tor.ContactEmail)
		address, err := mail.ParseAddress(value)
		if value == "" || err != nil || address.Address != value {
			return ""
		}
		return value
	}
	value := strings.TrimSpace(s.cfg.Server.Contact.Security.Email)
	if value == "" {
		return ""
	}
	host := strings.TrimSpace(s.cfg.Server.FQDN)
	if host == "" {
		candidate := r.Host
		if s.isTrustedProxy(r) {
			if forwarded := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); validPublicHost(forwarded) {
				candidate = forwarded
			}
		}
		if validPublicHost(candidate) {
			if publicURL, err := url.Parse("//" + candidate); err == nil {
				host = publicURL.Hostname()
			}
		}
	}
	if host == "" || !validPublicHost(host) {
		return ""
	}
	if publicURL, err := url.Parse("//" + host); err == nil {
		host = publicURL.Hostname()
	}
	value = strings.ReplaceAll(value, "{fqdn}", host)
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value {
		return ""
	}
	return value
}

func (s *Server) handleSitemap(w http.ResponseWriter, r *http.Request) {
	pages := []struct {
		path       string
		changefreq string
		priority   string
	}{}
	for _, registered := range pageRegistry {
		if registered.Sitemap && registered.enabled(s) {
			pages = append(pages, struct {
				path       string
				changefreq string
				priority   string
			}{path: registered.Path, changefreq: registered.Changefreq, priority: registered.Priority})
		}
	}
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n")
	lastmod := time.Now().UTC().Format("2006-01-02")
	for _, page := range pages {
		if !s.robotAllowsPath(page.path) {
			continue
		}
		b.WriteString("  <url><loc>")
		_ = xml.EscapeText(&b, []byte(s.buildPublicURL(r, page.path)))
		fmt.Fprintf(&b, "</loc><lastmod>%s</lastmod><changefreq>%s</changefreq><priority>%s</priority></url>\n", lastmod, page.changefreq, page.priority)
	}
	b.WriteString("</urlset>\n")
	writePublicResource(w, r, "application/xml; charset=utf-8", b.String())
}

func (s *Server) handleFeed(w http.ResponseWriter, r *http.Request) {
	base := s.buildPublicURL(r, "/")
	if r.URL.Path == "/rss.xml" {
		body := `<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Mail</title><link>` + xmlText(base) + `</link><description>Mail project updates</description></channel></rss>`
		writePublicResource(w, r, "application/rss+xml; charset=utf-8", body)
		return
	}
	body := `<?xml version="1.0" encoding="UTF-8"?><feed xmlns="http://www.w3.org/2005/Atom"><id>` + xmlText(base) + `</id><title>Mail</title><updated>` + time.Now().UTC().Format(time.RFC3339) + `</updated><link href="` + xmlAttr(base) + `" rel="alternate"/></feed>`
	writePublicResource(w, r, "application/atom+xml; charset=utf-8", body)
}

func (s *Server) handleLLMS(w http.ResponseWriter, r *http.Request) { s.writeLLMS(w, r) }
func (s *Server) writeLLMS(w http.ResponseWriter, r *http.Request) {
	base := s.buildPublicURL(r, "")
	apiBase := api.APIBasePath()
	var body strings.Builder
	fmt.Fprintf(&body, "# Mail\n> Self-hosted mail infrastructure management service.\n\n## API\nBase URL: %s%s\n\n## Endpoints\n", base, apiBase)
	for _, route := range s.apiRouteRegistry() {
		if !route.Listed {
			continue
		}
		endpoint := base + strings.Replace(route.Path, "{api_version}", api.Version, 1)
		fmt.Fprintf(&body, "- %s %s - %s\n", route.Method, endpoint, route.Summary)
		for _, alias := range route.Aliases {
			fmt.Fprintf(&body, "- %s %s%s - Alias for %s\n", route.Method, base, alias, route.Summary)
		}
	}
	fmt.Fprintf(&body, "\n## Documentation\n- %s/server/help\n- %s/server/security\n", base, base)
	writePublicResource(w, r, "text/plain; charset=utf-8", body.String())
}

func (s *Server) robotAllowRules() []string {
	if len(s.cfg.Web.Robots.Allow) == 0 {
		return []string{"/", "/api"}
	}
	var rules []string
	for _, rule := range s.cfg.Web.Robots.Allow {
		if validRobotPath(rule) {
			rules = append(rules, rule)
		}
	}
	return rules
}

func (s *Server) robotAllowsPath(path string) bool {
	allowed := false
	for _, rule := range s.robotAllowRules() {
		if validRobotPath(rule) && strings.HasPrefix(path, rule) {
			allowed = true
		}
	}
	for _, rule := range s.cfg.Web.Robots.Deny {
		if validRobotPath(rule) && strings.HasPrefix(path, rule) {
			return false
		}
	}
	return allowed
}

func validRobotPath(rule string) bool {
	return strings.HasPrefix(rule, "/") && !strings.HasPrefix(rule, "//") && !strings.ContainsAny(rule, "\r\n")
}

func writePublicResource(w http.ResponseWriter, r *http.Request, contentType, body string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(body))
	}
}

func xmlText(value string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(value))
	return b.String()
}
func xmlAttr(value string) string { return strings.ReplaceAll(xmlText(value), "'", "&apos;") }
