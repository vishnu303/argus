// Phase 3 — JavaScript Deep Analysis (unified Step 13)

// Replaces the old Step 14 (GoLinkFinder) and Step 18 (gf Secret Scan) with a
// single pass that fetches each JS file once and runs multiple analyzers:
//
//	14.1  Collect & rank JS URLs from crawler outputs
//	14.2  Unified concurrent fetch (in-memory, proxy-aware)
//	14.3  Analyzers: jsluice URLs/objects, secret patterns, source maps, subdomains
//	14.4  Secret validation (live checks against provider APIs)
//	14.5  Output routing to DB, files, and ROI
package wildcard_flow

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vishnu303/argus/utils"
)

// rankJSURLs scores and sorts JS URLs by priority so high-value files are
// fetched first. Returns a new sorted slice (does not mutate input).
func rankJSURLs(urls []string) []string {
	type scored struct {
		url   string
		score int
	}

	scoredURLs := make([]scored, 0, len(urls))
	for _, u := range urls {
		scoredURLs = append(scoredURLs, scored{url: u, score: scoreJSURL(u)})
	}

	sort.SliceStable(scoredURLs, func(i, j int) bool {
		return scoredURLs[i].score > scoredURLs[j].score
	})

	out := make([]string, len(scoredURLs))
	for i, s := range scoredURLs {
		out[i] = s.url
	}
	return out
}

func scoreJSURL(raw string) int {
	lower := strings.ToLower(raw)

	// Priority 1: First-party app bundles
	p1 := []string{"/app.js", "/main.js", "/bundle.js", "/application.js", "/_next/static/", "/static/js/app"}
	for _, p := range p1 {
		if strings.Contains(lower, p) {
			return 100
		}
	}

	// Priority 2: Chunk files with app paths
	p2 := []string{"/chunks/", "/assets/js/", "/build/", "/dist/", "/static/js/"}
	for _, p := range p2 {
		if strings.Contains(lower, p) {
			return 50
		}
	}

	// Priority 3: Recent wayback URLs (year >= current-2). Year tokens only
	// count as cache-dir-style path segments (/2026/...) — a year anywhere
	// in the string (ids, versions, prices) is not a freshness signal.
	currentYear := time.Now().Year()
	for y := currentYear; y >= currentYear-2; y-- {
		if strings.Contains(lower, fmt.Sprintf("/%d/", y)) {
			return 25
		}
	}

	return 0
}

// writeJSPartialOutput saves whatever was collected so far when the step is
// skipped or cancelled mid-execution. This ensures no findings are lost.
func writeJSPartialOutput(c *Ctx, endpoints []string, secrets []secretFinding, subdomains []string, filesFetched, mapsFetched int, totalBytes int64) {
	endpoints = utils.DedupeLines(endpoints)
	if len(endpoints) > 0 {
		if f, err := os.Create(c.F.JSEndpointsOut); err == nil {
			for _, ep := range endpoints {
				fmt.Fprintln(f, ep)
			}
			f.Close()
		}
	}
	if len(secrets) > 0 {
		if f, err := os.Create(c.F.JSSecretsOut); err == nil {
			for _, sf := range secrets {
				fmt.Fprintf(f, "[%s] [%s] [%s] %s\n", sf.URL, sf.Pattern, sf.Status, sf.Context)
			}
			f.Close()
		}
	}
	subdomains = filterJSSubdomainsToScope(c, utils.DedupeLines(subdomains))
	if len(subdomains) > 0 {
		if f, err := os.Create(c.F.JSSubdomainsOut); err == nil {
			for _, s := range subdomains {
				fmt.Fprintln(f, s)
			}
			f.Close()
		}
		// Append to consolidated subdomains so partial discoveries still
		// appear in the report (mirrors the full-path behavior).
		appendSubsToConsolidated(c, subdomains)
	}
	meta := fmt.Sprintf("// JS Deep Analysis (PARTIAL) | Files: %d | Maps: %d | Size: %.2f MB | Endpoints: %d | Secrets: %d | Subdomains: %d\n",
		filesFetched, mapsFetched, float64(totalBytes)/(1024*1024), len(endpoints), len(secrets), len(subdomains))
	_ = os.WriteFile(c.F.JSMetadataOut, []byte(meta), 0644)
}

// ─────────────────────────────────────────────────────────────
// Fetch helpers
// ─────────────────────────────────────────────────────────────

// runJsluiceOnContent writes JS content to a temp file, runs jsluice urls,
// and returns extracted endpoints. Falls back to regex extraction on failure.
// fetchCtx (step timeout + skip signal) governs the jsluice execution.
func runJsluiceOnContent(c *Ctx, fetchCtx context.Context, body []byte, sourceURL string) []string {
	f, err := os.CreateTemp("", "jsluice_*.js")
	if err != nil {
		return regexExtractEndpoints(string(body), sourceURL, c)
	}
	tmpFile := f.Name()
	if _, err := f.Write(body); err != nil {
		f.Close()
		os.Remove(tmpFile)
		return regexExtractEndpoints(string(body), sourceURL, c)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmpFile)
		return regexExtractEndpoints(string(body), sourceURL, c)
	}
	defer os.Remove(tmpFile)

	tmpOut := tmpFile + ".urls.json"
	defer os.Remove(tmpOut)

	if err := c.Tb.RunJsluiceURLs(fetchCtx, tmpFile, tmpOut); err != nil || !utils.FileExists(tmpOut) {
		// Fallback to regex extraction
		return regexExtractEndpoints(string(body), sourceURL, c)
	}

	return parseJsluiceOutput(tmpOut, sourceURL, c)
}

// runJsluiceSecretsOnContent runs jsluice secrets on JS body and converts valid matches into secretFindings.
func runJsluiceSecretsOnContent(c *Ctx, fetchCtx context.Context, body []byte, sourceURL string) []secretFinding {
	if c == nil || c.Tb == nil || c.Tb.Runner == nil || len(body) == 0 {
		return nil
	}
	f, err := os.CreateTemp("", "jsluice_sec_*.js")
	if err != nil {
		return nil
	}
	tmpFile := f.Name()
	if _, wErr := f.Write(body); wErr != nil {
		_ = f.Close()
		_ = os.Remove(tmpFile)
		return nil
	}
	_ = f.Close()
	defer os.Remove(tmpFile)

	tmpOut := tmpFile + ".secrets.json"
	defer os.Remove(tmpOut)

	if err := c.Tb.RunJsluiceSecrets(fetchCtx, tmpFile, tmpOut); err != nil || !utils.FileExists(tmpOut) {
		return nil
	}
	data, rErr := os.Open(tmpOut)
	if rErr != nil {
		return nil
	}
	defer data.Close()

	var findings []secretFinding
	sc := utils.NewLargeScanner(data)
	for sc.Scan() {
		var entry struct {
			Kind     string         `json:"kind"`
			Data     map[string]any `json:"data"`
			Severity string         `json:"severity"`
			Context  map[string]any `json:"context"`
		}
		if json.Unmarshal(sc.Bytes(), &entry) != nil || entry.Kind == "" {
			continue
		}
		val := extractJsluiceSecretValue(entry.Data)
		if val == "" {
			continue
		}
		if !isLikelySecret("generic-secret", val) {
			continue
		}
		ctxSnippet := "[jsluice] " + val
		if idx := strings.Index(string(body), val); idx >= 0 {
			ctxSnippet = "[jsluice] " + extractSecretContextAt(string(body), idx, idx+len(val))
		}
		if isFalsePositiveContext(ctxSnippet) {
			continue
		}
		findings = append(findings, secretFinding{
			URL:          sourceURL,
			Pattern:      "jsluice-" + strings.ToLower(strings.TrimSpace(entry.Kind)),
			Status:       "unverified",
			Context:      ctxSnippet,
			MatchedValue: val,
		})
	}
	return findings
}

// jsluiceURLEntry represents one line of jsluice urls JSON output.
type jsluiceURLEntry struct {
	URL        string `json:"url"`
	Method     string `json:"method"`
	Type       string `json:"type"`
	Confidence string `json:"confidence"`
}

func parseJsluiceOutput(file, sourceURL string, c *Ctx) []string {
	f, err := os.Open(file)
	if err != nil {
		return nil
	}
	defer f.Close()

	var endpoints []string
	seen := make(map[string]bool)

	scanner := utils.NewLargeScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry jsluiceURLEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if entry.URL == "" {
			continue
		}

		// Resolve relative URLs cleanly against the source URL.
		resolved := entry.URL
		if !strings.HasPrefix(resolved, "http://") && !strings.HasPrefix(resolved, "https://") {
			base, baseErr := url.Parse(sourceURL)
			ref, refErr := url.Parse(resolved)
			if baseErr != nil || refErr != nil || base.Host == "" {
				continue
			}
			abs := base.ResolveReference(ref)
			if abs.Scheme != "http" && abs.Scheme != "https" {
				continue
			}
			resolved = abs.String()
		}
		if parsed, pErr := url.Parse(resolved); pErr != nil || (c != nil && !c.urlInScope(parsed)) {
			continue
		}
		if seen[resolved] {
			continue
		}
		seen[resolved] = true
		endpoints = append(endpoints, resolved)
	}
	return endpoints
}

// endpointPathRe matches quoted URL paths with at least two segments.
// Compiled once — regexExtractEndpoints runs once per fetched JS file.
var endpointPathRe = regexp.MustCompile(`["']((?:/[a-zA-Z0-9_\-./]+){2,})["']`)

// regexExtractEndpoints is the fallback when jsluice is unavailable or times out.
func regexExtractEndpoints(content, sourceURL string, c *Ctx) []string {
	matches := endpointPathRe.FindAllStringSubmatch(content, -1)

	var endpoints []string
	seen := make(map[string]bool)
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		path := m[1]
		if seen[path] || len(path) < 3 {
			continue
		}
		seen[path] = true

		// Resolve against source
		if u, err := url.Parse(sourceURL); err == nil && u.Host != "" {
			if c != nil && !c.urlInScope(u) {
				continue
			}
			endpoints = append(endpoints, u.Scheme+"://"+u.Host+path)
		} else {
			endpoints = append(endpoints, path)
		}
	}
	return endpoints
}

// ─────────────────────────────────────────────────────────────
// Secret scanning
// ─────────────────────────────────────────────────────────────

// extractEndpointsFromSourceMap pulls API paths from source map sources array
// and embedded sourcesContent original source files.
func extractEndpointsFromSourceMap(mapBody []byte, sourceURL string, c *Ctx) []string {
	var sm struct {
		Sources        []string `json:"sources"`
		SourcesContent []string `json:"sourcesContent"`
	}
	if err := json.Unmarshal(mapBody, &sm); err != nil {
		return nil
	}

	seen := make(map[string]bool)
	var endpoints []string
	addEp := func(ep string) {
		ep = strings.TrimSpace(ep)
		if ep != "" && !seen[ep] {
			seen[ep] = true
			endpoints = append(endpoints, ep)
		}
	}
	extractSourceMapPathEndpoints(sm.Sources, sourceURL, c, addEp)
	for _, srcContent := range sm.SourcesContent {
		if srcContent == "" {
			continue
		}
		for _, ep := range regexExtractEndpoints(srcContent, sourceURL, c) {
			addEp(ep)
		}
	}
	return endpoints
}

func extractSourceMapPathEndpoints(sources []string, sourceURL string, c *Ctx, addEp func(string)) {
	for _, s := range sources {
		if strings.HasPrefix(s, "webpack://") || strings.HasPrefix(s, "ng://") ||
			strings.HasPrefix(s, "vite://") || strings.HasPrefix(s, "file://") ||
			strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") {
			continue
		}
		lower := strings.ToLower(s)
		if strings.Contains(lower, "/api/") || strings.Contains(lower, "/v1/") ||
			strings.Contains(lower, "/v2/") || strings.Contains(lower, "endpoint") ||
			strings.Contains(lower, "route") || strings.Contains(lower, "handler") {
			if resolved := normalizeSourceMapEndpoint(s, sourceURL, c); resolved != "" {
				addEp(resolved)
			}
		}
	}
}

func normalizeSourceMapEndpoint(candidate, sourceURL string, c *Ctx) string {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(candidate), "http://") || strings.HasPrefix(strings.ToLower(candidate), "https://") {
		if parsed, err := url.Parse(candidate); err == nil && (c == nil || c.urlInScope(parsed)) {
			return candidate
		}
		return ""
	}
	if strings.HasPrefix(candidate, "/") && sourceURL != "" {
		if base, err := url.Parse(sourceURL); err == nil && base.Host != "" {
			if c != nil && !c.urlInScope(base) {
				return ""
			}
			return base.Scheme + "://" + base.Host + candidate
		}
	}
	return candidate
}

func extractJsluiceSecretValue(data map[string]any) string {
	if len(data) == 0 {
		return ""
	}
	preferred := []string{"secret", "match", "value", "key", "token", "password"}
	for _, k := range preferred {
		if s, ok := data[k].(string); ok && s != "" {
			return s
		}
	}
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if s, ok := data[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func extractSubdomainsFromSourceMap(mapBody []byte, domain string) []string {
	if domain == "" {
		return nil
	}
	var sm struct {
		SourcesContent []string `json:"sourcesContent"`
	}
	if err := json.Unmarshal(mapBody, &sm); err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var subs []string
	for _, content := range sm.SourcesContent {
		if content == "" {
			continue
		}
		for _, s := range extractSubdomainsFromJS(content, domain) {
			if !seen[s] {
				seen[s] = true
				subs = append(subs, s)
			}
		}
	}
	return subs
}

// ─────────────────────────────────────────────────────────────
// Secret validation
// ─────────────────────────────────────────────────────────────

// jsSubdomainReCache caches per-domain subdomain regexes — the pattern
// depends only on the scan domain, so compiling it once per file is waste.
var (
	jsSubdomainReCache   = make(map[string]*regexp.Regexp)
	jsSubdomainReCacheMu sync.Mutex
)

func jsSubdomainRegex(domain string) *regexp.Regexp {
	jsSubdomainReCacheMu.Lock()
	defer jsSubdomainReCacheMu.Unlock()
	if re, ok := jsSubdomainReCache[domain]; ok {
		return re
	}
	re := regexp.MustCompile(`(?i)[a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*)*\.` + regexp.QuoteMeta(domain))
	jsSubdomainReCache[domain] = re
	return re
}

func extractSubdomainsFromJS(content, domain string) []string {
	if domain == "" {
		return nil
	}

	// Match subdomains of the target domain
	matches := jsSubdomainRegex(domain).FindAllString(content, -1)

	staticExts := getStaticExtensions()
	seen := make(map[string]bool)
	var subs []string
	for _, m := range matches {
		m = strings.ToLower(strings.TrimSuffix(m, "."))
		if m == domain || seen[m] {
			continue
		}
		// Filter matches whose prefix before the domain looks like a static asset filename
		// (e.g. logo.png.example.com) without penalizing domains on newer TLDs like .zip or .mov.
		prefix := strings.TrimSuffix(m, "."+domain)
		if idx := strings.LastIndex(prefix, "."); idx >= 0 && staticExts[prefix[idx:]] {
			continue
		}
		seen[m] = true
		subs = append(subs, m)
	}
	return subs
}

// ─────────────────────────────────────────────────────────────
// Shared helpers (moved from old content_discovery.go)
// ─────────────────────────────────────────────────────────────

// localUserAgents contains common browser User-Agent strings.
