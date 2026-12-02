// Phase 3 — Content Discovery (Steps 11–16)
//
// Discovers URLs, endpoints, and directories from live hosts.
// Wayback/GAU run here (not in Phase 1) so URLs are collected
// only for validated live hosts.
//
//  11. Historical URL Discovery (Waybackurls + GAU) [Parallel]
//  12. Web Crawling (Katana + GoSpider) [Parallel, Optional]
//  13. Directory Fuzzing (ffuf) [Optional — requires --wordlist]
//  14. JavaScript Deep Analysis (jsluice + secrets) — see js_deep_analysis.go
//  15. HTTP Parameter Discovery (x8) [Optional]
//  16. URL Consolidation & Live Check (httpx) + ROI metadata
package wildcard_flow

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/flowkit"
	"github.com/vishnu303/argus/pkg/ingest"
	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/metadata"
	"github.com/vishnu303/argus/utils"
)

// ─────────────────────────────────────────────────────────────
// Step 11 — Historical URL Discovery (Waybackurls + GAU)
// ─────────────────────────────────────────────────────────────

// stepURLDiscovery runs Waybackurls and GAU in parallel on the target domain.
// Returns true if the scan should be cancelled.
func stepURLDiscovery(c *Ctx) flowkit.StepResult {
	if skipped, cancelled := c.resumeOrSkip("url_discovery", "Step 11: Historical URL Discovery"); skipped {
		return flowkit.StepResult{Cancelled: cancelled}
	}
	writeEmptyFile(c.F.WaybackOut)
	writeEmptyFile(c.F.GauOut)

	// Track individual tool results so we can detect total failure.
	var waybackOK, gauOK bool
	var resultMu sync.Mutex

	var urlDiscoverySkipped bool
	err := runWithSkip(c, "url discovery", func(sCtx context.Context) error {
		var wg sync.WaitGroup
		wg.Add(2)

		go func() {
			defer wg.Done()
			logger.ToolStart("Waybackurls")
			logger.FileDebug("waybackurls input: domain=%s out=%s", c.Domain, c.F.WaybackOut)
			if err := c.Tb.RunWaybackurls(sCtx, c.Domain, c.F.WaybackOut); err != nil {
				if c.Verbose && sCtx.Err() == nil {
					logger.ToolFail("Waybackurls", err.Error())
				}
				logger.FileDebug("waybackurls failed: %v", err)
			} else {
				resultMu.Lock()
				waybackOK = true
				resultMu.Unlock()
				logger.ToolDone("Waybackurls")
			}
		}()

		go func() {
			defer wg.Done()
			logger.ToolStart("GAU")
			logger.FileDebug("gau input: domain=%s out=%s", c.Domain, c.F.GauOut)
			if err := c.Tb.RunGau(sCtx, c.Domain, c.F.GauOut); err != nil {
				if c.Verbose && sCtx.Err() == nil {
					logger.ToolFail("GAU", err.Error())
				}
				logger.FileDebug("gau failed: %v", err)
			} else {
				resultMu.Lock()
				gauOK = true
				resultMu.Unlock()
				logger.ToolDone("GAU")
			}
		}()

		wg.Wait()
		return nil
	})

	if err == ErrToolSkipped {
		urlDiscoverySkipped = true
	}

	if c.ScanID > 0 {
		if utils.FileExists(c.F.WaybackOut) {
			count, _ := ingestScopedURLsFile(c, c.F.WaybackOut, "waybackurls")
			label := ""
			if urlDiscoverySkipped {
				label = " (partial)"
			}
			logger.Result(count, "archived URLs via Wayback Machine%s", label)
		}
		if utils.FileExists(c.F.GauOut) {
			count, _ := ingestScopedURLsFile(c, c.F.GauOut, "gau")
			label := ""
			if urlDiscoverySkipped {
				label = " (partial)"
			}
			logger.Result(count, "archived URLs via GAU%s", label)
		}
	}

	waybackCount, _ := utils.CountFileLines(c.F.WaybackOut)
	gauCount, _ := utils.CountFileLines(c.F.GauOut)
	resultMu.Lock()
	urlOK := waybackOK || gauOK
	resultMu.Unlock()
	if urlDiscoverySkipped || urlOK || waybackCount > 0 || gauCount > 0 {
		c.markStepCompleteIfNoFailure("url_discovery")
	} else {
		c.markStepFailedSafe("url_discovery", fmt.Errorf("both Waybackurls and GAU failed"))
	}
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

// ─────────────────────────────────────────────────────────────
// Step 12 — Web Crawling (Katana + GoSpider)
// ─────────────────────────────────────────────────────────────

// stepWebCrawling runs Katana and GoSpider in parallel.
// Returns true if the scan should be cancelled.
func stepWebCrawling(c *Ctx) flowkit.StepResult {
	if skipped, cancelled := c.resumeOrSkip("web_crawling", "Step 12: Web Crawling"); skipped {
		return flowkit.StepResult{Cancelled: cancelled}
	}

	if c.SkipCrawl {
		logger.Skip("Skipping Web Crawling (--skip-crawl)")
		c.markStepCompleteIfNoFailure("web_crawling")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}
	writeEmptyFile(c.F.KatanaOut)
	writeEmptyFile(c.F.GospiderOut)
	var katanaOK, gospiderOK bool
	var crawlMu sync.Mutex

	liveHostCount, _ := utils.CountFileLines(c.F.HttpxLiveHosts)
	if liveHostCount == 0 {
		logger.Warning("No live hosts found — skipping web crawling")
		c.markStepCompleteIfNoFailure("web_crawling")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}
	logger.FileDebug("web_crawling input: %s (%d live hosts)", c.F.HttpxLiveHosts, liveHostCount)

	var crawlSkipped bool
	err := runWithSkip(c, "web crawling", func(sCtx context.Context) error {
		var wg sync.WaitGroup
		wg.Add(2)

		go func() {
			defer wg.Done()
			logger.ToolStart("Katana")
			logger.FileDebug("katana input: %s out=%s", c.F.HttpxLiveHosts, c.F.KatanaOut)
			if err := c.Tb.RunKatana(sCtx, c.F.HttpxLiveHosts, c.F.KatanaOut); err != nil {
				if sCtx.Err() == nil {
					logger.ToolFail("Katana", err.Error())
				}
			} else {
				crawlMu.Lock()
				katanaOK = true
				crawlMu.Unlock()
				logger.ToolDone("Katana")
			}
		}()

		go func() {
			defer wg.Done()
			logger.ToolStart("GoSpider")
			logger.FileDebug("gospider input: %s out=%s", c.F.HttpxLiveHosts, c.F.GospiderOut)
			if err := c.Tb.RunGoSpider(sCtx, c.F.HttpxLiveHosts, c.F.GospiderOut); err != nil {
				if sCtx.Err() == nil {
					logger.ToolFail("GoSpider", err.Error())
				}
			} else {
				crawlMu.Lock()
				gospiderOK = true
				crawlMu.Unlock()
				logger.ToolDone("GoSpider")
			}
		}()

		wg.Wait()
		return nil
	})

	if err == ErrToolSkipped {
		crawlSkipped = true
	}

	if c.ScanID > 0 {
		if utils.FileExists(c.F.KatanaOut) {
			count, _ := ingestScopedURLsFile(c, c.F.KatanaOut, "katana")
			label := ""
			if crawlSkipped {
				label = " (partial)"
			}
			logger.Result(count, "URLs crawled by Katana%s", label)
		}
		if utils.FileExists(c.F.GospiderOut) {
			count, _ := ingestScopedURLsFile(c, c.F.GospiderOut, "gospider")
			label := ""
			if crawlSkipped {
				label = " (partial)"
			}
			logger.Result(count, "URLs crawled by GoSpider%s", label)
		}
	}

	// Mark step based on outcome: complete if at least one crawler succeeded
	// or the step was skipped; failed only if both crawlers failed.
	katanaCount, _ := utils.CountFileLines(c.F.KatanaOut)
	gospiderCount, _ := utils.CountFileLines(c.F.GospiderOut)
	crawlMu.Lock()
	crawlOK := katanaOK || gospiderOK
	crawlMu.Unlock()
	if crawlSkipped || crawlOK || katanaCount > 0 || gospiderCount > 0 {
		c.markStepCompleteIfNoFailure("web_crawling")
	} else {
		c.markStepFailedSafe("web_crawling", fmt.Errorf("both Katana and GoSpider failed"))
	}
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

// ─────────────────────────────────────────────────────────────
// Step 15 — HTTP Parameter Discovery (x8)
// ─────────────────────────────────────────────────────────────

// stepParamDiscovery discovers HTTP parameters with x8 (Step 15).
// After a successful run it converts discovered params into parameterized URLs
// (written to X8URLsOut) so they flow into Step 16 consolidation and
// downstream scanners (Nuclei/Dalfox).
// Returns true if the scan should be cancelled.
func stepParamDiscovery(c *Ctx) flowkit.StepResult {
	if skipped, cancelled := c.resumeOrSkip("param_discovery", "Step 15: HTTP Parameter Discovery (x8)"); skipped {
		return flowkit.StepResult{Cancelled: cancelled}
	}

	if c.SkipX8 {
		logger.Skip("Skipping x8 (--skip-x8)")
		c.markStepCompleteIfNoFailure("param_discovery")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	writeEmptyFile(c.F.X8Out)
	writeEmptyFile(c.F.X8URLsOut)

	// Preflight check
	liveHostCount, _ := utils.CountFileLines(c.F.HttpxLiveHosts)
	if liveHostCount == 0 {
		logger.Warning("No live hosts found — skipping x8 parameter discovery")
		c.markStepCompleteIfNoFailure("param_discovery")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	// Merge FfufDiscoveredURLs and high-signal endpoints, verify liveness when
	// possible so dead archive URLs do not consume the 150-target cap, then rank.
	x8InputFile := c.F.X8Input

	x8Targets := collectLiveX8Targets(c)

	if len(x8Targets) == 0 {
		logger.Warning("No targets found for parameter discovery — skipping x8")
		c.markStepCompleteIfNoFailure("param_discovery")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	// Write targets to x8InputFile
	if err := writeX8Input(x8InputFile, x8Targets); err != nil {
		c.markStepFailedSafe("param_discovery", err)
		logger.Error("Failed to prepare x8 input: %v", err)
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	logger.ToolStart("x8")

	// Validate parameters wordlist if configured or available via SecLists.
	paramWordlist := resolveX8ParamWordlist(c)

	var x8Skipped bool
	if err := runWithSkip(c, "x8", func(sCtx context.Context) error {
		return c.Tb.RunX8WithWordlist(sCtx, x8InputFile, c.F.X8Out, paramWordlist)
	}); err != nil {
		if err == ErrToolSkipped {
			x8Skipped = true
		} else {
			c.markStepFailedSafe("param_discovery", err)
			logger.Warning("x8 failed: %v", err)
		}
	}

	if utils.FileExists(c.F.X8Out) {
		count := convertX8ToURLs(c.F.X8Out, c.F.X8URLsOut)
		var stored int
		if c.ScanID > 0 {
			stored = storeX8ParamCounts(c.ScanID, c.F.X8Out)
		}
		label := ""
		if x8Skipped {
			label = " (partial)"
		}
		logger.Result(count, "hidden parameters discovered%s", label)
		if stored > 0 {
			logger.Info("Stored x8 param counts for %d URLs%s", stored, label)
		}
	}

	c.markStepCompleteIfNoFailure("param_discovery")
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

// ingestScopedURLsFile ingests a crawler URL file into the DB, applying the
// user scope filter when one is configured. The ingest layer only enforces
// domain-suffix scope, so with a narrow scope config in-domain but
// out-of-scope URLs would otherwise persist in the DB. The source file is
// left untouched — downstream readers apply their own filtering.
func ingestScopedURLsFile(c *Ctx, filePath, source string) (int, error) {
	if c.ScopeFilter == nil && c.Domain == "" {
		return ingest.ParseURLsFile(c.ScanID, filePath, source)
	}
	tmp := filePath + ".scoped.tmp"
	if err := copyFile(filePath, tmp); err != nil {
		return ingest.ParseURLsFile(c.ScanID, filePath, source)
	}
	defer os.Remove(tmp)
	_ = utils.FilterFileLines(tmp, func(line string) bool {
		parsed, err := url.Parse(strings.TrimSpace(line))
		if err != nil || parsed.Hostname() == "" {
			return true // non-URL/noise lines pass through; the parser drops them
		}
		return c.hostInScope(parsed.Hostname())
	})
	return ingest.ParseURLsFile(c.ScanID, tmp, source)
}

// collectLiveX8Targets gathers a wider pool of high-ROI x8 candidates,
// live-checks them with httpx when available so dead archive URLs don't waste
// paramDiscoveryCap slots, and falls back to the unverified top cap if live
// probing is unavailable or returns no live URLs.
func collectLiveX8Targets(c *Ctx) []string {
	candidates := collectX8TargetsWithLimit(c, paramDiscoveryCap*4)
	if len(candidates) == 0 || c == nil || c.Tb == nil || c.F.X8PrecheckOut == "" || c.cancelled() {
		if len(candidates) > paramDiscoveryCap {
			return candidates[:paramDiscoveryCap]
		}
		return candidates
	}

	precheckIn := c.F.X8Input + ".precheck.tmp"
	if err := writeX8Input(precheckIn, candidates); err != nil {
		if len(candidates) > paramDiscoveryCap {
			return candidates[:paramDiscoveryCap]
		}
		return candidates
	}
	defer os.Remove(precheckIn)
	writeEmptyFile(c.F.X8PrecheckOut)

	logger.SubStep("Live-checking %d x8 candidate endpoints...", len(candidates))
	err := runWithSkip(c, "httpx (x8 precheck)", func(sCtx context.Context) error {
		return c.Tb.RunHttpxURLCheck(sCtx, precheckIn, c.F.X8PrecheckOut)
	})
	if err == nil || err == ErrToolSkipped {
		if liveLines, rErr := utils.ReadNonEmptyLines(c.F.X8PrecheckOut); rErr == nil && len(liveLines) > 0 {
			live := make([]string, 0, len(liveLines))
			for _, line := range liveLines {
				u := extractPrimaryURL(line)
				if parsed, pErr := url.Parse(u); pErr == nil && c.urlInScope(parsed) {
					live = append(live, u)
				}
			}
			live = rankAndCapX8Targets(live, paramDiscoveryCap)
			if len(live) > 0 {
				logger.Info("Selected %d confirmed-live endpoints for x8 parameter discovery", len(live))
				return live
			}
		}
	}

	if len(candidates) > paramDiscoveryCap {
		return candidates[:paramDiscoveryCap]
	}
	return candidates
}

// collectX8Targets merges ffuf discoveries and high-signal crawler
// endpoints, deduplicates them, ranks them by ROI score, and caps the
// result at paramDiscoveryCap — the highest-value targets win instead of
// whichever 150 happened to be read first.
func collectX8Targets(c *Ctx) []string {
	return collectX8TargetsWithLimit(c, paramDiscoveryCap)
}

func collectX8TargetsWithLimit(c *Ctx, maxCap int) []string {
	var x8Targets []string

	// Add ffuf fuzzing results
	if utils.FileExists(c.F.FfufDiscoveredURLs) {
		if lines, err := utils.ReadNonEmptyLines(c.F.FfufDiscoveredURLs); err == nil {
			x8Targets = append(x8Targets, lines...)
		}
	}

	// Collect and add high-signal crawler endpoints (no limit to collect all possible targets)
	crawlerFiles := []string{
		c.F.KatanaOut,
		c.F.GospiderOut,
		c.F.JSEndpointsOut,
		c.F.WaybackOut,
		c.F.GauOut,
	}
	highSignal := collectHighSignalEndpoints(c, crawlerFiles)
	x8Targets = append(x8Targets, highSignal...)

	return rankAndCapX8Targets(x8Targets, maxCap)
}

func rankAndCapX8Targets(targets []string, maxCap int) []string {
	targets = utils.DedupeLines(targets)
	if maxCap <= 0 || len(targets) <= maxCap {
		return targets
	}
	type scoredTarget struct {
		url   string
		score int
	}
	scored := make([]scoredTarget, len(targets))
	for i, t := range targets {
		scored[i] = scoredTarget{url: t, score: urlROIScore(t)}
	}
	slices.SortStableFunc(scored, func(a, b scoredTarget) int {
		return cmp.Compare(b.score, a.score)
	})
	out := make([]string, 0, maxCap)
	for _, s := range scored[:maxCap] {
		out = append(out, s.url)
	}
	return out
}

// writeX8Input writes the target list to x8's input file.
func writeX8Input(x8InputFile string, x8Targets []string) error {
	fIn, err := os.Create(x8InputFile)
	if err != nil {
		return err
	}
	for _, t := range x8Targets {
		_, _ = fIn.WriteString(t + "\n")
	}
	fIn.Close()
	return nil
}

// resolveX8ParamWordlist picks the x8 parameter wordlist: the configured
// wordlist when it exists, else SecLists auto-detect, else empty to fall
// back to x8's built-in parameter list.
func resolveX8ParamWordlist(c *Ctx) string {
	if c.Cfg != nil && c.Cfg.General.Wordlists.Parameters != "" && utils.FileExists(c.Cfg.General.Wordlists.Parameters) {
		return c.Cfg.General.Wordlists.Parameters
	}
	if autoWl := config.ResolveSecListFile("Discovery/Web-Content/burp-parameter-names.txt"); autoWl != "" {
		logger.Info("Auto-detected SecLists parameter wordlist for x8: %s", autoWl)
		return autoWl
	}
	if c.Cfg != nil && c.Cfg.General.Wordlists.Parameters != "" {
		logger.Warning("x8 parameters wordlist not found: %s", c.Cfg.General.Wordlists.Parameters)
	}
	logger.Info("SecLists parameter wordlist not found on device — falling back to x8's built-in parameter list")
	return ""
}

// collectHighSignalEndpoints reads raw URLs from crawler and discovery files,
// filters for in-scope high-signal parameters/endpoints (dynamic extensions,
// API paths, interesting keywords), deduplicates them by host+path, and
// returns a slice of URLs.
func collectHighSignalEndpoints(c *Ctx, files []string) []string {
	seen := make(map[string]bool)
	var endpoints []string

	// Dynamic extensions to look for
	extensions := []string{
		".php", ".aspx", ".asp", ".jsp", ".jspx", ".do", ".action", ".cfm", ".pl", ".py", ".rb", ".cgi",
	}

	// Interesting API and functional paths
	keywords := []string{
		"/api/", "/v1/", "/v2/", "/v3/", "/rest/", "/graphql/", "/json",
		"/login", "/register", "/auth", "/search", "/query", "/download", "/upload", "/file", "/admin", "/panel", "/debug", "/config",
	}

	liveHosts := loadLiveHostSet(c)
	for _, file := range files {
		if !utils.FileExists(file) {
			continue
		}

		f, err := os.Open(file)
		if err != nil {
			continue
		}

		archiveOnly := c != nil && (file == c.F.WaybackOut || file == c.F.GauOut)
		var hostFilter map[string]bool
		if archiveOnly && len(liveHosts) > 0 {
			hostFilter = liveHosts
		}
		c.scanHighSignalFile(f, seen, &endpoints, extensions, keywords, hostFilter)
		f.Close()
	}

	return endpoints
}

func loadLiveHostSet(c *Ctx) map[string]bool {
	if c == nil || c.F.HttpxLiveHosts == "" || !utils.FileExists(c.F.HttpxLiveHosts) {
		return nil
	}
	lines, err := utils.ReadNonEmptyLines(c.F.HttpxLiveHosts)
	if err != nil || len(lines) == 0 {
		return nil
	}
	set := make(map[string]bool, len(lines))
	for _, line := range lines {
		if h := hostFromRawURL(line); h != "" {
			set[h] = true
		}
	}
	return set
}

// scanHighSignalFile extracts deduplicated, in-scope high-signal URLs from one file.
func (c *Ctx) scanHighSignalFile(f *os.File, seen map[string]bool, endpoints *[]string, extensions, keywords []string, liveHosts map[string]bool) {
	scanner := utils.NewLargeScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Clean line (strip GoSpider tags if present, or spaces)
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		rawURL := fields[0]

		// Parse URL to validate and normalize
		parsed, err := url.Parse(rawURL)
		if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
			continue
		}

		// Crawler output may reference third-party hosts — never feed those to x8.
		if !c.hostInScope(parsed.Hostname()) {
			continue
		}
		if len(liveHosts) > 0 && !liveHosts[strings.ToLower(parsed.Hostname())] {
			continue
		}

		// Match criteria
		if isHighSignalURL(parsed, extensions, keywords) {
			// Normalize to host+path for deduplication (strip query params and fragment)
			dedupKey := parsed.Scheme + "://" + parsed.Host + parsed.Path
			if !seen[dedupKey] {
				seen[dedupKey] = true
				// Keep the original URL
				*endpoints = append(*endpoints, rawURL)
			}
		}
	}
}

// isHighSignalURL reports whether the parsed URL matches dynamic-extension,
// keyword-path, or query-parameter criteria.
func isHighSignalURL(parsed *url.URL, extensions, keywords []string) bool {
	// Clean/normalize path
	pathLower := strings.ToLower(parsed.Path)

	// 0. Static resources cannot host injection points — reject them even
	// when they carry query strings (e.g. /image.png?id=1).
	for ext := range getStaticExtensions() {
		if strings.HasSuffix(pathLower, ext) {
			return false
		}
	}

	// 1. Check extensions
	for _, ext := range extensions {
		if strings.HasSuffix(pathLower, ext) || strings.Contains(pathLower, ext+"/") {
			return true
		}
	}

	// 2. Check keywords in path
	for _, kw := range keywords {
		if strings.Contains(pathLower, kw) {
			return true
		}
	}

	// 3. Check if it already has query parameters (high signal for dynamic behavior)
	return parsed.RawQuery != ""
}

// ─────────────────────────────────────────────────────────────
// Step 16 — URL Consolidation & Live Check
// ─────────────────────────────────────────────────────────────

// stepURLConsolidation merges all URL sources, live-checks them with Httpx,
// and enriches ROI metadata for high-value targets.
// Returns true if the scan should be cancelled.
func stepURLConsolidation(c *Ctx) flowkit.StepResult {
	if skipped, cancelled := c.resumeOrSkip("url_consolidation", "Step 16: URL Consolidation & Live Check"); skipped {
		return flowkit.StepResult{Cancelled: cancelled}
	}
	writeEmptyFile(c.F.AllURLsRaw)
	_ = os.Remove(c.F.AllURLsLive)
	_ = os.Remove(c.F.AllURLsLiveJSON)

	sources := c.urlSources()
	logger.SubStep("Merging URLs from %d sources...", len(sources))
	logger.FileDebug("url_consolidation sources: %v", sources)
	if err := utils.MergeAndDeduplicate(sources, c.F.AllURLsRaw); err != nil {
		c.markStepFailedSafe("url_consolidation", err)
		logger.Warning("URL merge failed: %v", err)
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	// Sanitize: unescape \uXXXX sequences, strip non-URL lines (GoSpider tags,
	// relative paths from source extractors), and re-deduplicate.
	// Filter out any out-of-scope hostnames via c.hostInScope.
	if err := utils.SanitizeURLFile(c.F.AllURLsRaw, c.hostInScope); err != nil {
		logger.Warning("URL sanitization failed: %v", err)
	}
	rawCount, _ := utils.CountFileLines(c.F.AllURLsRaw)
	logger.Info("Consolidated %d unique URLs from all sources", rawCount)
	logger.FileDebug("url_consolidation merged %d raw URLs -> %s", rawCount, c.F.AllURLsRaw)

	// Live-check all URLs with httpx
	urlCheckSkipped, usedFallback := liveCheckConsolidatedURLs(c)

	// Persist live URLs into DB so GetScanStats / query commands reflect reality.
	// This is intentionally after the skip/fallback block so both paths populate the DB.
	persistLiveURLs(c, urlCheckSkipped, usedFallback)

	// ROI metadata enrichment (capped at per-host 5 and total metadataHostCap=250)
	enrichROIMetadata(c)

	c.markStepCompleteIfNoFailure("url_consolidation")
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

// liveCheckConsolidatedURLs runs the httpx JSONL URL live-check, extracts
// scoped plain URLs into c.F.AllURLsLive for downstream tools, and falls back
// to raw URLs only when no fresh check output exists.
func liveCheckConsolidatedURLs(c *Ctx) (urlCheckSkipped, usedFallback bool) {
	logger.ToolStart("httpx")
	rawCount2, _ := utils.CountFileLines(c.F.AllURLsRaw)
	logger.FileDebug("httpx_url_check input: %s (%d URLs) json=%s out=%s",
		c.F.AllURLsRaw, rawCount2, c.F.AllURLsLiveJSON, c.F.AllURLsLive)

	err := runWithSkip(c, "httpx (URL check)", func(sCtx context.Context) error {
		return c.Tb.RunHttpxURLCheckJSON(sCtx, c.F.AllURLsRaw, c.F.AllURLsLiveJSON)
	})
	if err != nil {
		if err == ErrToolSkipped {
			urlCheckSkipped = true
		} else {
			c.markStepFailedSafe("url_consolidation", err)
			logger.Warning("URL live-check failed: %v", err)
		}
		if utils.FileExists(c.F.AllURLsLiveJSON) && fileModifiedAfter(c.F.AllURLsLiveJSON, c.StartTime) {
			if liveCount, exErr := extractLiveURLsFromHttpxJSON(c, c.F.AllURLsLiveJSON, c.F.AllURLsLive); exErr == nil && liveCount > 0 {
				logger.Success("  %d partial live URLs recovered", liveCount)
				return urlCheckSkipped, false
			}
		}
		// Fallback: use raw URLs if live-check fails/is skipped and no
		// fresh output exists from this scan session.
		if !utils.FileExists(c.F.AllURLsLive) || !fileModifiedAfter(c.F.AllURLsLive, c.StartTime) {
			usedFallback = true
			logger.Info("Live-check unavailable — using unverified URLs")
			if copyErr := copyFile(c.F.AllURLsRaw, c.F.AllURLsLive); copyErr != nil {
				logger.Warning("Failed to copy raw URLs as fallback: %v", copyErr)
			}
		}
		return urlCheckSkipped, usedFallback
	}

	liveCount, exErr := extractLiveURLsFromHttpxJSON(c, c.F.AllURLsLiveJSON, c.F.AllURLsLive)
	if exErr != nil {
		logger.Warning("Failed to extract plain URLs from httpx JSON output: %v", exErr)
	}
	logger.Success("  %d live URLs confirmed", liveCount)
	logger.FileDebug("httpx_url_check output: %d live URLs -> %s", liveCount, c.F.AllURLsLive)
	return urlCheckSkipped, usedFallback
}

// extractLiveURLsFromHttpxJSON streams httpx JSONL records, filters URLs by
// HTTP(S) scheme and scan scope, and writes deduplicated plain URLs to outPath.
func extractLiveURLsFromHttpxJSON(c *Ctx, jsonPath, outPath string) (int, error) {
	inFile, err := os.Open(jsonPath)
	if err != nil {
		return 0, err
	}
	defer inFile.Close()

	var urls []string
	seen := make(map[string]bool)
	scanner := utils.NewLargeScanner(inFile)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var res ingest.HttpxResult
		if err := json.Unmarshal([]byte(line), &res); err != nil {
			continue
		}
		rawURL := strings.TrimSpace(res.URL)
		if rawURL == "" {
			continue
		}
		parsed, err := url.Parse(rawURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
			continue
		}
		if !c.urlInScope(parsed) || seen[rawURL] {
			continue
		}
		seen[rawURL] = true
		urls = append(urls, rawURL)
	}
	if err := scanner.Err(); err != nil {
		logger.Warning("httpx JSONL scanner error in %s: %v", jsonPath, err)
	}
	if err := utils.WriteLines(outPath, urls); err != nil {
		return 0, err
	}
	return len(urls), nil
}

// persistLiveURLs stores the live URL set into the DB and logs the
// consolidated count. Verified JSON outputs store real status codes, while
// unverified fallback raw URLs are stored with status_code = 0.
func persistLiveURLs(c *Ctx, urlCheckSkipped, usedFallback bool) {
	if c.ScanID <= 0 {
		return
	}

	var (
		dbCount int
		err     error
	)
	if !usedFallback && utils.FileExists(c.F.AllURLsLiveJSON) && fileModifiedAfter(c.F.AllURLsLiveJSON, c.StartTime) {
		scopedPath, cleanup, fErr := c.filterHttpxFileToScope(c.F.AllURLsLiveJSON)
		if fErr != nil {
			scopedPath = c.F.AllURLsLiveJSON
			cleanup = func() {}
		}
		dbCount, err = ingest.ParseHttpxURLCheckOutput(c.ScanID, scopedPath)
		cleanup()
	} else if utils.FileExists(c.F.AllURLsLive) {
		scopedPath, cleanup, fErr := c.filterURLTextFileToScope(c.F.AllURLsLive)
		if fErr != nil {
			scopedPath = c.F.AllURLsLive
			cleanup = func() {}
		}
		dbCount, err = ingest.ParseLiveURLsFile(c.ScanID, scopedPath, "httpx-url-check")
		cleanup()
	} else {
		return
	}

	if err != nil {
		logger.Warning("Failed to persist live URLs to DB: %v", err)
		return
	}
	label := ""
	if usedFallback {
		label = " (from fallback)"
	} else if urlCheckSkipped {
		label = " (partial)"
	}
	logger.Result(dbCount, "verified live URLs consolidated%s", label)
}

// enrichROIMetadata collects lightweight metadata for high-value URLs.
func enrichROIMetadata(c *Ctx) {
	if c.ScanID <= 0 || !utils.FileExists(c.F.AllURLsLive) {
		return
	}
	metaTargetCount := collectScopedROIMetadataTargetsFromFile(c, c.F.AllURLsLive, c.F.ROIMetadataTargets, 5, metadataHostCap)
	if metaTargetCount <= 0 {
		return
	}
	logger.SubStep("Collecting lightweight metadata for %d high-value URLs...", metaTargetCount)
	metaTargets, _ := utils.ReadNonEmptyLines(c.F.ROIMetadataTargets)
	if len(metaTargets) > metadataHostCap {
		metaTargets = metaTargets[:metadataHostCap]
	}
	if count, err := metadata.CollectURLMetadataScoped(c.GoCtx, c.ScanID, metaTargets, c.Proxy, c.hostInScope); err != nil {
		logger.Warning("URL metadata enrichment failed: %v", err)
	} else if count > 0 {
		logger.Result(count, "ROI candidate URLs enriched with metadata")
	}
}

// ─────────────────────────────────────────────────────────────
// Step 14 — Directory Fuzzing (ffuf)
// ─────────────────────────────────────────────────────────────

// ffufMaxTimeout returns the total time budget for the entire ffuf step
// (all hosts combined), not per-host.
func ffufMaxTimeout(c *Ctx) time.Duration {
	if c != nil && c.Cfg != nil && c.Cfg.Tools.Ffuf.MaxTimeout > 0 {
		return time.Duration(c.Cfg.Tools.Ffuf.MaxTimeout) * time.Minute
	}
	return time.Duration(config.DefaultConfig().Tools.Ffuf.MaxTimeout) * time.Minute
}

// stepDirFuzzing runs ffuf when a wordlist is provided via --wordlist.
// A single timeout (ffuf MaxTimeout) applies to the entire step, not per-host.
// Returns true if the scan should be cancelled.
func stepDirFuzzing(c *Ctx) flowkit.StepResult {
	if skipped, cancelled := c.resumeOrSkip("dir_fuzzing", "Step 13: Directory Fuzzing (ffuf)"); skipped {
		return flowkit.StepResult{Cancelled: cancelled}
	}

	writeEmptyFile(c.F.FfufOut)
	writeEmptyFile(c.F.FfufDiscoveredURLs)
	// Remove leftover ffuf temp files from aborted runs so stale results are
	// never parsed into the current scan.
	cleanupFfufTmpFiles(c.F.FfufOut)

	if !resolveFfufWordlist(c) {
		c.markStepCompleteIfNoFailure("dir_fuzzing")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	// Validate wordlist file exists before invoking ffuf.
	if !utils.FileExists(c.WordlistPath) {
		logger.Warning("ffuf wordlist not found: %s", c.WordlistPath)
		logger.Info("Install seclists (apt install seclists / pacman -S seclists) or provide a valid --wordlist path")
		logger.FileDebug("ffuf skipped: wordlist does not exist at %s", c.WordlistPath)
		c.markStepCompleteIfNoFailure("dir_fuzzing")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	if c != nil && c.WAFHosts == nil {
		c.refreshPassiveWAFMap()
	}

	liveHosts := ffufTargetHosts(c)
	if len(liveHosts) == 0 {
		logger.Skip("Skipping Directory Fuzzing (no in-scope live hosts)")
		c.markStepCompleteIfNoFailure("dir_fuzzing")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	var allResults []localFfufResult
	var resultsMu sync.Mutex

	logger.ToolStart("ffuf")

	var ffufSkipped bool
	if err := runWithSkip(c, "ffuf", func(sCtx context.Context) error {
		return fuzzAllHostsWithFfuf(c, sCtx, liveHosts, &allResults, &resultsMu)
	}); err != nil {
		if err == ErrToolSkipped {
			ffufSkipped = true
		} else {
			c.markStepFailedSafe("dir_fuzzing", err)
			logger.Warning("ffuf failed: %v", err)
		}
	} else {
		logger.ToolDone("ffuf")
	}

	writeFfufOutputs(c, allResults)

	if c.ScanID > 0 && utils.FileExists(c.F.FfufOut) {
		count, err := ingest.ParseFfufOutput(c.ScanID, c.F.FfufOut)
		if err != nil {
			logger.Warning("Failed to parse ffuf results: %v", err)
		} else {
			c.FfufTotalFindings = count
			label := ""
			if ffufSkipped {
				label = " (partial)"
			}
			logger.Result(count, "hidden paths discovered via fuzzing%s", label)
		}
	}

	c.markStepCompleteIfNoFailure("dir_fuzzing")
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

// localFfufResult mirrors one hit in ffuf's JSON output.
type localFfufResult struct {
	Input  map[string]string `json:"input"`
	URL    string            `json:"url"`
	Status int               `json:"status"`
}

// resolveFfufWordlist fills c.WordlistPath from SecLists when unset and
// returns false when no wordlist is available (step should skip).
func resolveFfufWordlist(c *Ctx) bool {
	if c.WordlistPath != "" {
		return true
	}
	if autoWl := config.ResolveSecListFile("Discovery/Web-Content/common.txt"); autoWl != "" {
		c.WordlistPath = autoWl
		logger.Info("Auto-detected SecLists wordlist for ffuf: %s", autoWl)
		return true
	}
	logger.Skip("Skipping Directory Fuzzing (no wordlist — run 'argus setup')")
	logger.Info("Provide --wordlist or run 'argus setup' to install SecLists")
	return false
}

// ffufTargetHosts returns the ROI-ranked, capped live-host list, falling
// back to the root domain when no live hosts exist. Ranking before the cap
// guarantees the highest-value hosts win the fuzzing budget instead of
// whichever hosts happen to sit first in the file (port variants of
// low-signal hosts would otherwise consume cap slots).
func ffufTargetHosts(c *Ctx) []string {
	liveHosts, _ := utils.ReadNonEmptyLines(c.F.HttpxLiveHosts)
	liveHosts = rankLiveHosts(c.ScanID, liveHosts)
	if len(liveHosts) > ffufHostCap {
		liveHosts = liveHosts[:ffufHostCap]
	}
	if len(liveHosts) == 0 && c.Domain != "" && c.hostInScope(c.Domain) {
		// Fallback to root domain when it satisfies scope rules.
		liveHosts = []string{"https://" + c.Domain}
	}
	return liveHosts
}

const (
	defaultFfufHostConcurrency = 4
	wafSafeFfufRate            = 10
)

func ffufHostConcurrency(c *Ctx, totalHosts int) int {
	workers := defaultFfufHostConcurrency
	if c != nil && c.Cfg != nil && c.Cfg.Tools.Ffuf.HostConcurrency > 0 {
		workers = c.Cfg.Tools.Ffuf.HostConcurrency
	}
	if totalHosts > 0 && workers > totalHosts {
		workers = totalHosts
	}
	if workers < 1 {
		workers = 1
	}
	return workers
}

func ffufRateForHost(c *Ctx, host string, workers int) int {
	rate := 0
	if c != nil && c.Cfg != nil && c.Cfg.RateLimits.GlobalRPS > 0 && workers > 1 {
		perWorker := c.Cfg.RateLimits.GlobalRPS / workers
		if perWorker < 1 {
			perWorker = 1
		}
		rate = perWorker
	}
	if c != nil && len(c.WAFHosts) > 0 {
		hostname := hostFromRawURL(host)
		if _, isWAF := c.WAFHosts[hostname]; isWAF {
			if rate == 0 || rate > wafSafeFfufRate {
				rate = wafSafeFfufRate
			}
		}
	}
	return rate
}

// fuzzAllHostsWithFfuf runs ffuf across hosts using a bounded worker pool under
// a single step timeout, granting each host a fair per-host budget so one slow
// host cannot consume the budget of the rest. When the per-host floor pushes
// host count × floor past totalBudget × workers, the ROI-ranked list is
// truncated cleanly.
func fuzzAllHostsWithFfuf(c *Ctx, sCtx context.Context, liveHosts []string, allResults *[]localFfufResult, resultsMu *sync.Mutex) error {
	if len(liveHosts) == 0 {
		return nil
	}

	totalBudget := ffufMaxTimeout(c)
	stepCtx, cancel := context.WithTimeout(sCtx, totalBudget)
	defer cancel()

	workers := ffufHostConcurrency(c, len(liveHosts))
	effectiveBudget := totalBudget * time.Duration(workers)
	perHostBudget := effectiveBudget / time.Duration(len(liveHosts))
	if perHostBudget < 2*time.Minute {
		perHostBudget = 2 * time.Minute
	}
	if perHostBudget > totalBudget {
		perHostBudget = totalBudget
	}

	maxHosts := int(effectiveBudget / perHostBudget)
	if maxHosts < 1 {
		maxHosts = 1
	}
	if len(liveHosts) > maxHosts {
		logger.Info("ffuf time budget (%s, %d workers) allows %d of %d live hosts at %s/host — remaining hosts skipped (ROI-ranked)",
			totalBudget, workers, maxHosts, len(liveHosts), perHostBudget)
		liveHosts = liveHosts[:maxHosts]
	}
	if workers > 1 {
		logger.SubStep("Running ffuf across %d hosts (%d concurrent workers)...", len(liveHosts), workers)
	}

	jobs := make(chan string, len(liveHosts))
	for _, host := range liveHosts {
		jobs <- host
	}
	close(jobs)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for host := range jobs {
				if stepCtx.Err() != nil {
					return
				}
				hostCtx, hostCancel := context.WithTimeout(stepCtx, perHostBudget)
				maxRate := ffufRateForHost(c, host, workers)
				fuzzSingleHost(c, hostCtx, host, maxRate, allResults, resultsMu)
				hostCancel()
			}
		}()
	}
	wg.Wait()
	return stepCtx.Err()
}

// fuzzSingleHost fuzzes one host and appends decoded ffuf results.
func fuzzSingleHost(c *Ctx, stepCtx context.Context, host string, maxRate int, allResults *[]localFfufResult, resultsMu *sync.Mutex) {
	target := strings.TrimSpace(host)
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "https://" + target
	}
	targetURL := target
	if parsed, err := url.Parse(target); err == nil && parsed.Scheme != "" && parsed.Host != "" {
		// Strip redirect paths, queries, and fragments so /FUZZ probes the host root cleanly.
		targetURL = parsed.Scheme + "://" + parsed.Host + "/FUZZ"
	} else {
		if !strings.HasSuffix(targetURL, "/") {
			targetURL += "/"
		}
		targetURL += "FUZZ"
	}

	// Unique per-host temp file: os.CreateTemp guarantees no collision
	// with stale files from aborted runs.
	tmpFfuf, tmpErr := os.CreateTemp(filepath.Dir(c.F.FfufOut), "ffuf_tmp_*.json")
	if tmpErr != nil {
		logger.Warning("ffuf: cannot create temp output file: %v", tmpErr)
		return
	}
	tmpFfufOut := tmpFfuf.Name()
	tmpFfuf.Close() // ffuf manages the file itself

	logger.FileDebug("ffuf input: target=%s wordlist=%s rate=%d out=%s", targetURL, c.WordlistPath, maxRate, tmpFfufOut)
	if err := c.Tb.RunFfufWithFUZZRate(stepCtx, targetURL, c.WordlistPath, tmpFfufOut, maxRate); err == nil && utils.FileExists(tmpFfufOut) {
		appendFfufResults(tmpFfufOut, allResults, resultsMu)
	} else if err != nil && stepCtx.Err() == nil {
		logger.Warning("ffuf failed on host %s: %v", targetURL, err)
	} else if err != nil && errors.Is(stepCtx.Err(), context.DeadlineExceeded) {
		logger.FileDebug("ffuf per-host budget exhausted on %s", targetURL)
	}
	os.Remove(tmpFfufOut)
}

// appendFfufResults decodes ffuf's JSON output and appends the hits.
func appendFfufResults(tmpFfufOut string, allResults *[]localFfufResult, resultsMu *sync.Mutex) {
	fIn, openErr := os.Open(tmpFfufOut)
	if openErr != nil {
		return
	}
	var payload struct {
		Results []localFfufResult `json:"results"`
	}
	if jsonErr := json.NewDecoder(fIn).Decode(&payload); jsonErr == nil {
		resultsMu.Lock()
		*allResults = append(*allResults, payload.Results...)
		resultsMu.Unlock()
	}
	fIn.Close()
}

// writeFfufOutputs writes the consolidated ffuf JSON and the discovered URL
// list.
func writeFfufOutputs(c *Ctx, allResults []localFfufResult) {
	// Write consolidated results to c.F.FfufOut
	consolidatedPayload := struct {
		Results []localFfufResult `json:"results"`
	}{Results: allResults}
	if jsData, err := json.Marshal(consolidatedPayload); err == nil {
		_ = os.WriteFile(c.F.FfufOut, jsData, 0644)
	}

	// Write extracted URLs to c.F.FfufDiscoveredURLs (deduplicated — the same
	// path can be discovered on multiple hosts).
	if len(allResults) > 0 {
		var urls []string
		for _, res := range allResults {
			if u := strings.TrimSpace(res.URL); u != "" {
				urls = append(urls, u)
			}
		}
		if urls = utils.DedupeLines(urls); len(urls) > 0 {
			writeStringLinesFile(c.F.FfufDiscoveredURLs, urls)
		}
	}
}

// cleanupFfufTmpFiles removes leftover ffuf temp files (ffuf_tmp_*.json) from
// aborted runs in the same directory as referenceFile.
func cleanupFfufTmpFiles(referenceFile string) {
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(referenceFile), "ffuf_tmp_*.json"))
	if err != nil {
		return
	}
	for _, m := range matches {
		_ = os.Remove(m)
	}
}

// extractPrimaryURL strips auxiliary tokens (like httpx status codes) and
// returns the leading URL field from a scanner line.
func extractPrimaryURL(raw string) string {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// isUsefulJSURL checks if a URL is a JavaScript file and filters out common
// third-party libraries to maximize the value of the JS download limit.
func isUsefulJSURL(raw string) bool {
	if !isJavaScriptURL(raw) {
		return false
	}

	lower := strings.ToLower(raw)

	stopwords := []string{
		"jquery", "bootstrap", "react", "react-dom", "vue", "angular",
		"moment", "lodash", "underscore", "chart", "d3", "analytics",
		"gtm.js", "google-analytics", "ads.js", "tracking", "fontawesome",
		"recaptcha", "polyfill", "vendor.js", "node_modules", "swagger-ui",
	}

	for _, stopword := range stopwords {
		if strings.Contains(lower, stopword) {
			return false
		}
	}
	return true
}

// isJavaScriptURL returns true when the URL path ends in .js, ignoring query
// strings and fragments.
func isJavaScriptURL(raw string) bool {
	raw = extractPrimaryURL(raw)
	if raw == "" {
		return false
	}
	if idx := strings.IndexAny(raw, "?#"); idx >= 0 {
		raw = raw[:idx]
	}
	return strings.HasSuffix(strings.ToLower(raw), ".js")
}

// ─────────────────────────────────────────────────────────────
// convertX8ToURLs — Step 15 helper
// ─────────────────────────────────────────────────────────────

// x8Result represents one entry in x8's -O json output.
type x8Result struct {
	Method      string             `json:"method"`
	URL         string             `json:"url"`
	FoundParams []x8FoundParameter `json:"found_params"`
}

type x8FoundParameter struct {
	Name string `json:"name"`
}

// parseX8Results tolerantly parses x8 JSON output. x8 normally emits one JSON
// object per line; retried, truncated, or noise-polluted runs can leave the
// file as multiple concatenated documents or a partial trailing line, which
// breaks whole-file unmarshalling. We try the whole file first, then fall back
// to per-line extraction, deduplicating by (Method, URL) and merging parameters.
func parseX8Results(data []byte) []x8Result {
	var results []x8Result
	if err := json.Unmarshal(data, &results); err == nil {
		return dedupeX8Results(results)
	}

	var out []x8Result
	scanner := utils.NewLargeScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var single x8Result
		if err := json.Unmarshal([]byte(line), &single); err != nil {
			continue
		}
		if single.URL == "" {
			continue
		}
		out = append(out, single)
	}
	return dedupeX8Results(out)
}

// dedupeX8Results merges duplicate entries sharing the same (Method, URL) while
// preserving distinct HTTP methods and uniting discovered parameters.
func dedupeX8Results(results []x8Result) []x8Result {
	indexByKey := make(map[string]int, len(results))
	var out []x8Result
	for _, r := range results {
		if r.URL == "" {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(r.Method))
		if method == "" {
			method = "GET"
		}
		r.Method = method
		key := method + "\x00" + r.URL
		if idx, exists := indexByKey[key]; exists {
			seenParam := make(map[string]bool, len(out[idx].FoundParams))
			for _, ep := range out[idx].FoundParams {
				seenParam[ep.Name] = true
			}
			for _, p := range r.FoundParams {
				if p.Name != "" && !seenParam[p.Name] {
					seenParam[p.Name] = true
					out[idx].FoundParams = append(out[idx].FoundParams, p)
				}
			}
			continue
		}
		indexByKey[key] = len(out)
		// Deduplicate params within the initial entry too.
		seenParam := make(map[string]bool, len(r.FoundParams))
		uniqueParams := make([]x8FoundParameter, 0, len(r.FoundParams))
		for _, p := range r.FoundParams {
			if p.Name != "" && !seenParam[p.Name] {
				seenParam[p.Name] = true
				uniqueParams = append(uniqueParams, p)
			}
		}
		r.FoundParams = uniqueParams
		out = append(out, r)
	}
	return out
}

func buildParameterizedX8URL(rawURL string, foundParams []x8FoundParameter) string {
	var paramPairs []string
	for _, p := range foundParams {
		if p.Name != "" {
			paramPairs = append(paramPairs, url.QueryEscape(p.Name)+"=1")
		}
	}
	if len(paramPairs) == 0 {
		return ""
	}
	qs := strings.Join(paramPairs, "&")
	// Insert discovered params before any #fragment — appending blindly
	// would bury them inside the fragment where servers never see them.
	base := rawURL
	if parsed, perr := url.Parse(rawURL); perr == nil {
		if parsed.RawQuery != "" {
			parsed.RawQuery += "&" + qs
		} else {
			parsed.RawQuery = qs
		}
		base = parsed.String()
	} else if strings.Contains(base, "?") {
		base += "&" + qs
	} else {
		base += "?" + qs
	}
	return base
}

// convertX8ToURLs parses x8's JSON output and writes parameterized URLs
// to outputFile.
func convertX8ToURLs(x8JSON, outputFile string) int {
	if !utils.FileExists(x8JSON) {
		return 0
	}

	data, err := os.ReadFile(x8JSON)
	if err != nil || len(data) == 0 {
		return 0
	}

	results := parseX8Results(data)

	f, err := os.Create(outputFile)
	if err != nil {
		return 0
	}
	defer f.Close()
	w := bufio.NewWriter(f)

	count := 0
	seenOut := make(map[string]bool)
	for _, r := range results {
		paramURL := buildParameterizedX8URL(r.URL, r.FoundParams)
		if paramURL == "" || seenOut[paramURL] {
			continue
		}
		seenOut[paramURL] = true
		fmt.Fprintln(w, paramURL)
		count++
	}
	w.Flush()
	return count
}

// storeX8ParamCounts parses x8's JSON output and stores the number of
// discovered parameters per URL in url_metadata for ROI scoring (keyed by both
// the constructed X8URLsOut target and base URL so ROI matches consolidated URLs).
func storeX8ParamCounts(scanID int64, x8JSON string) int {
	if !utils.FileExists(x8JSON) {
		return 0
	}

	data, err := os.ReadFile(x8JSON)
	if err != nil || len(data) == 0 {
		return 0
	}

	results := parseX8Results(data)

	stored := 0
	for _, r := range results {
		if r.URL == "" || len(r.FoundParams) == 0 {
			continue
		}
		parsed, parseErr := url.Parse(strings.TrimSpace(r.URL))
		if parseErr != nil || parsed.Hostname() == "" {
			continue
		}
		hostLower := strings.ToLower(parsed.Hostname())
		paramURL := buildParameterizedX8URL(r.URL, r.FoundParams)
		targets := []string{r.URL}
		if paramURL != "" && paramURL != r.URL {
			targets = []string{paramURL, r.URL}
		}
		wroteAny := false
		for _, target := range targets {
			if err := database.UpsertURLMetadata(scanID, database.URLMetadata{
				URL:        target,
				Host:       hostLower,
				ParamCount: len(r.FoundParams),
			}); err != nil {
				logger.Warning("Failed to store x8 param count for %s: %v", target, err)
			} else {
				wroteAny = true
			}
		}
		if wroteAny {
			stored++
		}
	}
	return stored
}
