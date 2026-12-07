package metadata

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/tools"
	"github.com/vishnu303/argus/utils"
)

var (
	formTagRegex     = regexp.MustCompile(`<form(?:[\s/>]|$)`)
	fileInputRegex   = regexp.MustCompile(`type\s*=\s*(?:"file"|'file'|file(?:[\s/>]|$))`)
	hiddenInputRegex = regexp.MustCompile(`type\s*=\s*(?:"hidden"|'hidden'|hidden(?:[\s/>]|$))`)
)

func parseProxyURL(proxy string) (*neturl.URL, error) {
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		return nil, nil
	}
	u, err := neturl.Parse(proxy)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL %q: %w", proxy, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("invalid proxy URL %q: unsupported scheme %q", proxy, u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("invalid proxy URL %q: missing host", proxy)
	}
	return u, nil
}

func filterTargetsByAllowHost(targets []string, allowHost func(string) bool) []string {
	if allowHost == nil {
		return targets
	}
	allowed := make([]string, 0, len(targets))
	for _, raw := range targets {
		parsed, err := neturl.Parse(strings.TrimSpace(raw))
		if err != nil || parsed.Hostname() == "" {
			continue
		}
		if allowHost(strings.ToLower(parsed.Hostname())) {
			allowed = append(allowed, raw)
		}
	}
	return allowed
}

const (
	defaultConcurrency = 4
	// maxBodyBytes limits the response body reading to 256KB.
	maxBodyBytes = 262144
)

// CollectorOptions configures authenticated metadata probing and rate limiting.
type CollectorOptions struct {
	Proxy     string
	AllowHost func(string) bool
	Cookie    string
	Headers   []string
	GlobalRPS int
}

// sessionCookiePrefixes are common cookie name patterns that indicate
// session or authentication cookies.
var sessionCookiePrefixes = []string{
	"session", "sess", "sid", "jsessionid", "phpsessid",
	"asp.net_sessionid", "connect.sid", "_session",
	"auth", "token", "jwt", "access_token",
}

// We reuse the central User-Agent pool defined in pkg/tools.

type httpSignal struct {
	URL                 string
	Host                string
	HeadersJSON         string
	HasCSP              bool
	HasCacheHeaders     bool
	LoginSurface        bool
	ResponseBytes       int
	FormCount           int
	HasFileUpload       bool
	HiddenInputCount    int
	CORSWildcard        bool
	HasInsecureCookies  bool
	HasSessionCookie    bool
	HasDangerousMethods bool
}

// CollectHostMetadata fetches lightweight metadata for live host URLs and
// stores one record per host for ROI scoring. The ctx is propagated to every
// HTTP request so the scan cancels promptly on SIGINT/SIGTERM.
func CollectHostMetadata(ctx context.Context, scanID int64, urls []string, proxy string) (int, error) {
	return CollectHostMetadataScoped(ctx, scanID, urls, proxy, nil)
}

// CollectHostMetadataScoped is like CollectHostMetadata, but enforces
// allowHost on HTTP redirects so out-of-scope targets are not followed.
func CollectHostMetadataScoped(ctx context.Context, scanID int64, urls []string, proxy string, allowHost func(string) bool) (int, error) {
	return CollectHostMetadataWithOptions(ctx, scanID, urls, CollectorOptions{
		Proxy:     proxy,
		AllowHost: allowHost,
	})
}

// CollectHostMetadataWithOptions fetches lightweight metadata for live host URLs
// with optional custom auth headers, cookies, proxy, and GlobalRPS throttling.
func CollectHostMetadataWithOptions(ctx context.Context, scanID int64, urls []string, opts CollectorOptions) (int, error) {
	if _, err := parseProxyURL(opts.Proxy); err != nil {
		return 0, err
	}
	targets := filterTargetsByAllowHost(DedupeByHost(urls), opts.AllowHost)
	if len(targets) == 0 {
		return 0, nil
	}

	results := collectSignals(ctx, targets, opts)
	count := 0
	for _, signal := range results {
		err := database.UpsertHostMetadata(scanID, database.HostMetadata{
			Host:                signal.Host,
			BaseURL:             signal.URL,
			HeadersJSON:         signal.HeadersJSON,
			HasCSP:              signal.HasCSP,
			HasCacheHeaders:     signal.HasCacheHeaders,
			LoginSurface:        signal.LoginSurface,
			ResponseBytes:       signal.ResponseBytes,
			CORSWildcard:        signal.CORSWildcard,
			HasInsecureCookies:  signal.HasInsecureCookies,
			HasSessionCookie:    signal.HasSessionCookie,
			HasDangerousMethods: signal.HasDangerousMethods,
		})
		if err != nil {
			logger.FileDebug("metadata: UpsertHostMetadata failed for %s: %v", signal.Host, err)
			return count, fmt.Errorf("upsert host metadata for %s: %w", signal.Host, err)
		}
		count++
	}

	return count, nil
}

// CollectURLMetadata fetches lightweight metadata for selected high-value URLs
// and stores per-path signals for ROI scoring. The ctx is propagated to every
// HTTP request so the scan cancels promptly on SIGINT/SIGTERM.
func CollectURLMetadata(ctx context.Context, scanID int64, urls []string, proxy string) (int, error) {
	return CollectURLMetadataScoped(ctx, scanID, urls, proxy, nil)
}

// CollectURLMetadataScoped is like CollectURLMetadata, but enforces
// allowHost on HTTP redirects so out-of-scope targets are not followed.
func CollectURLMetadataScoped(ctx context.Context, scanID int64, urls []string, proxy string, allowHost func(string) bool) (int, error) {
	return CollectURLMetadataWithOptions(ctx, scanID, urls, CollectorOptions{
		Proxy:     proxy,
		AllowHost: allowHost,
	})
}

// CollectURLMetadataWithOptions fetches lightweight metadata for selected URLs
// with optional custom auth headers, cookies, proxy, and GlobalRPS throttling.
func CollectURLMetadataWithOptions(ctx context.Context, scanID int64, urls []string, opts CollectorOptions) (int, error) {
	if _, err := parseProxyURL(opts.Proxy); err != nil {
		return 0, err
	}
	targets := filterTargetsByAllowHost(DedupeByURL(urls), opts.AllowHost)
	if len(targets) == 0 {
		return 0, nil
	}

	results := collectSignals(ctx, targets, opts)
	count := 0
	for _, signal := range results {
		err := database.UpsertURLMetadata(scanID, database.URLMetadata{
			URL:              signal.URL,
			Host:             signal.Host,
			HeadersJSON:      signal.HeadersJSON,
			HasCSP:           signal.HasCSP,
			HasCacheHeaders:  signal.HasCacheHeaders,
			LoginSurface:     signal.LoginSurface,
			ResponseBytes:    signal.ResponseBytes,
			FormCount:        signal.FormCount,
			HasFileUpload:    signal.HasFileUpload,
			HiddenInputCount: signal.HiddenInputCount,
		})
		if err != nil {
			logger.FileDebug("metadata: UpsertURLMetadata failed for %s: %v", signal.URL, err)
			return count, fmt.Errorf("upsert url metadata for %s: %w", signal.URL, err)
		}
		count++
	}

	return count, nil
}

func collectSignals(ctx context.Context, urls []string, opts CollectorOptions) []httpSignal {
	client := newMetadataHTTPClient(opts.Proxy, opts.AllowHost)

	jobs := make(chan string)
	results := make(chan httpSignal, defaultConcurrency*4)
	var wg sync.WaitGroup

	for range defaultConcurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				if ctx.Err() != nil {
					return
				}
				if signal, ok := fetchSignalWithOptions(ctx, client, target, opts); ok {
					results <- signal
				}
			}
		}()
	}

	go func() {
		// Each target runs GET + OPTIONS (2 requests). Default is 5 targets/sec
		// (~10 HTTP reqs/sec); honor GlobalRPS when set.
		interval := 200 * time.Millisecond
		if opts.GlobalRPS > 0 {
			targetsPerSec := max(1, opts.GlobalRPS/2)
			interval = time.Second / time.Duration(targetsPerSec)
			if interval < 10*time.Millisecond {
				interval = 10 * time.Millisecond
			}
		}
		limiter := time.NewTicker(interval)
		defer limiter.Stop()
		for _, target := range urls {
			select {
			case <-ctx.Done():
				close(jobs)
				return
			case <-limiter.C:
				select {
				case jobs <- target:
				case <-ctx.Done():
					close(jobs)
					return
				}
			}
		}
		close(jobs)
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	var collected []httpSignal
	for result := range results {
		collected = append(collected, result)
	}

	return collected
}

func newMetadataHTTPClient(proxy string, allowHost func(string) bool) *http.Client {
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:       utils.ModernBrowserTLSConfig(),
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 6 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   2,
	}
	if proxyURL, err := parseProxyURL(proxy); err == nil && proxyURL != nil {
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	return &http.Client{
		Timeout:   12 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			scheme := strings.ToLower(req.URL.Scheme)
			if scheme != "http" && scheme != "https" {
				return http.ErrUseLastResponse
			}
			destHost := strings.ToLower(req.URL.Hostname())
			if allowHost != nil {
				if !allowHost(destHost) {
					return http.ErrUseLastResponse
				}
				return nil
			}
			if len(via) > 0 {
				origHost := strings.ToLower(via[0].URL.Hostname())
				if origHost != destHost && !strings.HasSuffix(destHost, "."+origHost) {
					return http.ErrUseLastResponse
				}
			}
			return nil
		},
	}
}

func fetchSignal(ctx context.Context, client *http.Client, rawURL string) (httpSignal, bool) {
	return fetchSignalWithOptions(ctx, client, rawURL, CollectorOptions{})
}

func applyRequestAuthHeaders(req *http.Request, opts CollectorOptions) {
	hasCookieHeader := false
	for _, h := range opts.Headers {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		if strings.EqualFold(key, "Cookie") {
			hasCookieHeader = true
		}
		req.Header.Set(key, strings.TrimSpace(v))
	}
	if opts.Cookie != "" && !hasCookieHeader {
		req.Header.Set("Cookie", opts.Cookie)
	}
}

func fetchSignalWithOptions(ctx context.Context, client *http.Client, rawURL string, opts CollectorOptions) (httpSignal, bool) {
	parsed, err := neturl.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Hostname() == "" {
		return httpSignal{}, false
	}

	req, err := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	if err != nil {
		return httpSignal{}, false
	}
	req.Header.Set("User-Agent", tools.RandomUA())
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
	applyRequestAuthHeaders(req, opts)

	resp, err := client.Do(req)
	if err != nil {
		return httpSignal{}, false
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return httpSignal{}, false
	}

	// Attribute signals to the final landing target after any redirects so Host,
	// BaseURL/URL, response metadata, and the follow-up OPTIONS probe stay aligned.
	finalURL := rawURL
	finalHost := strings.ToLower(parsed.Hostname())
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
		if h := strings.ToLower(resp.Request.URL.Hostname()); h != "" {
			finalHost = h
		}
	}

	lowerBody := strings.ToLower(string(body))
	formCount, hasFileUpload, hiddenInputCount := analyzeForms(lowerBody)

	// Cookie security analysis
	hasInsecureCookies, hasSessionCookie := AnalyzeCookies(resp.Header["Set-Cookie"])

	// OPTIONS method detection (follow-up request for dangerous methods)
	hasDangerousMethods := checkDangerousMethodsWithOptions(ctx, client, finalURL, opts)

	return httpSignal{
		URL:                 finalURL,
		Host:                finalHost,
		HeadersJSON:         marshalHeaders(resp.Header),
		HasCSP:              resp.Header.Get("Content-Security-Policy") != "",
		HasCacheHeaders:     hasCacheHeaders(resp.Header),
		LoginSurface:        detectLoginSurface(lowerBody),
		ResponseBytes:       len(body),
		FormCount:           formCount,
		HasFileUpload:       hasFileUpload,
		HiddenInputCount:    hiddenInputCount,
		CORSWildcard:        resp.Header.Get("Access-Control-Allow-Origin") == "*",
		HasInsecureCookies:  hasInsecureCookies,
		HasSessionCookie:    hasSessionCookie,
		HasDangerousMethods: hasDangerousMethods,
	}, true
}

// marshalHeaders serializes response headers to JSON, collapsing
// single-value headers to a plain string.
func marshalHeaders(header http.Header) string {
	headers := make(map[string]any, len(header))
	for key, values := range header {
		if len(values) == 1 {
			headers[key] = values[0]
		} else {
			headers[key] = values
		}
	}
	headersJSON, _ := json.Marshal(headers)
	return string(headersJSON)
}

// hasCacheHeaders reports whether any common caching header is present.
func hasCacheHeaders(header http.Header) bool {
	return header.Get("Cache-Control") != "" ||
		header.Get("ETag") != "" ||
		header.Get("Expires") != "" ||
		header.Get("Vary") != ""
}

// detectLoginSurface reports whether the (lowercased) body looks like a
// login page: a form or password input plus login-related text.
func detectLoginSurface(lowerBody string) bool {
	hasFormOrPasswordInput := formTagRegex.MatchString(lowerBody) ||
		strings.Contains(lowerBody, `type="password"`) ||
		strings.Contains(lowerBody, `type='password'`) ||
		strings.Contains(lowerBody, `type=password`)

	return hasFormOrPasswordInput && (strings.Contains(lowerBody, "password") ||
		strings.Contains(lowerBody, "sign in") ||
		strings.Contains(lowerBody, "signin") ||
		strings.Contains(lowerBody, "log in") ||
		strings.Contains(lowerBody, "login") ||
		strings.Contains(lowerBody, "forgot password") ||
		strings.Contains(lowerBody, "oauth"))
}

// analyzeForms counts forms and hidden inputs and detects file upload
// fields in the (lowercased) body.
func analyzeForms(lowerBody string) (formCount int, hasFileUpload bool, hiddenInputCount int) {
	formCount = len(formTagRegex.FindAllStringIndex(lowerBody, -1))
	hasFileUpload = fileInputRegex.MatchString(lowerBody)
	hiddenInputCount = len(hiddenInputRegex.FindAllStringIndex(lowerBody, -1))
	return formCount, hasFileUpload, hiddenInputCount
}

func DedupeByHost(urls []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		parsed, err := neturl.Parse(raw)
		if err != nil || parsed.Hostname() == "" {
			continue
		}
		host := strings.ToLower(parsed.Hostname())
		if !seen[host] {
			seen[host] = true
			out = append(out, raw)
		}
	}
	return out
}

func DedupeByURL(urls []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		out = append(out, raw)
	}
	return out
}

// AnalyzeCookies inspects Set-Cookie headers for missing security flags.
// Returns (hasInsecureCookies, hasSessionCookie).
func AnalyzeCookies(setCookies []string) (bool, bool) {
	if len(setCookies) == 0 {
		return false, false
	}

	var hasInsecure, hasSession bool

	for _, cookie := range setCookies {
		// Check if this looks like a session cookie by name
		nameEnd := strings.Index(cookie, "=")
		if nameEnd > 0 {
			name := strings.ToLower(strings.TrimSpace(cookie[:nameEnd]))
			for _, prefix := range sessionCookiePrefixes {
				if strings.Contains(name, prefix) {
					hasSession = true
					break
				}
			}
		}

		// Parse attributes after the first ';' to check security flags.
		// Only check the attribute portion, not the name=value part,
		// to avoid false positives from values containing "secure".
		parts := strings.Split(cookie, ";")
		hasSecureFlag := false
		hasHTTPOnlyFlag := false
		for _, part := range parts[1:] { // skip name=value
			attr := strings.ToLower(strings.TrimSpace(part))
			if attr == "secure" {
				hasSecureFlag = true
			}
			if attr == "httponly" {
				hasHTTPOnlyFlag = true
			}
		}
		if !hasSecureFlag || !hasHTTPOnlyFlag {
			hasInsecure = true
		}
	}

	return hasInsecure, hasSession
}

// checkDangerousMethodsWithOptions sends an OPTIONS request and checks if the server
// advertises PUT or DELETE in the Allow header.
func checkDangerousMethodsWithOptions(ctx context.Context, client *http.Client, rawURL string, opts CollectorOptions) bool {
	req, err := http.NewRequestWithContext(ctx, "OPTIONS", rawURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", tools.RandomUA())
	applyRequestAuthHeaders(req, opts)

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	// Drain body to allow connection reuse
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))

	allow := resp.Header.Get("Allow")
	if allow == "" {
		return false
	}
	// Split on comma and check exact method names to avoid substring
	// false positives (e.g., "OUTPUT" matching "PUT").
	for _, method := range strings.Split(allow, ",") {
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "PUT" || method == "DELETE" {
			return true
		}
	}
	return false
}
