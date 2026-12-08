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
	urlSettled, err := runWithSkipTracked(c, "url discovery", func(sCtx context.Context) error {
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

	waybackCount, gauCount := ingestURLDiscoveryOutputs(c, urlSettled, urlDiscoverySkipped)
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

func ingestURLDiscoveryOutputs(c *Ctx, urlSettled, urlDiscoverySkipped bool) (int, int) {
	if !urlSettled {
		logger.Warning("URL discovery exceeded skip grace window — skipping post-parse to avoid file races")
		return 0, 0
	}
	label := ""
	if urlDiscoverySkipped {
		label = " (partial)"
	}
	if c.ScanID > 0 {
		if utils.FileExists(c.F.WaybackOut) {
			count, _ := ingestScopedURLsFile(c, c.F.WaybackOut, "waybackurls")
			logger.Result(count, "archived URLs via Wayback Machine%s", label)
		}
		if utils.FileExists(c.F.GauOut) {
			count, _ := ingestScopedURLsFile(c, c.F.GauOut, "gau")
			logger.Result(count, "archived URLs via GAU%s", label)
		}
	}
	waybackCount, _ := utils.CountFileLines(c.F.WaybackOut)
	gauCount, _ := utils.CountFileLines(c.F.GauOut)
	if !c.cancelled() {
		harvestLateSubdomainsFromFiles(c, []string{c.F.WaybackOut, c.F.GauOut}, "archive")
	}
	return waybackCount, gauCount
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

	writeEmptyFile(c.F.KatanaOut)
	removeFileIfExists(c.F.KatanaOut + ".jsonl")
	writeEmptyFile(c.F.GospiderOut)

	if c.SkipCrawl {
		logger.Skip("Skipping Web Crawling (--skip-crawl)")
		c.markStepCompleteIfNoFailure("web_crawling")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}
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
	crawlSettled, err := runWithSkipTracked(c, "web crawling", func(sCtx context.Context) error {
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

	var katanaCount, gospiderCount int
	if !crawlSettled {
		logger.Warning("Web crawling exceeded skip grace window — skipping post-parse to avoid file races")
	} else {
		ingestCrawledOutputs(c, crawlSkipped)
		if !c.cancelled() {
			harvestLateSubdomainsFromFiles(c, []string{c.F.KatanaOut, c.F.GospiderOut}, "crawler")
		}
		katanaCount, _ = utils.CountFileLines(c.F.KatanaOut)
		gospiderCount, _ = utils.CountFileLines(c.F.GospiderOut)
	}

	// Mark step based on outcome: complete if at least one crawler succeeded
	// or the step was skipped; failed only if both crawlers failed.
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

func ingestCrawledOutputs(c *Ctx, crawlSkipped bool) {
	if c == nil || c.ScanID <= 0 {
		return
	}
	label := ""
	if crawlSkipped {
		label = " (partial)"
	}
	if utils.FileExists(c.F.KatanaOut) {
		count, _ := ingestScopedURLsFile(c, c.F.KatanaOut, "katana")
		logger.Result(count, "URLs crawled by Katana%s", label)
	}
	katanaJSONL := c.F.KatanaOut + ".jsonl"
	if utils.FileExists(katanaJSONL) {
		if epCount, _ := ingest.ParseKatanaJSONLFile(c.ScanID, katanaJSONL); epCount > 0 {
			logger.Info("Extracted %d form/XHR endpoints from Katana JSONL", epCount)
		}
	}
	if utils.FileExists(c.F.GospiderOut) {
		count, _ := ingestScopedURLsFile(c, c.F.GospiderOut, "gospider")
		logger.Result(count, "URLs crawled by GoSpider%s", label)
	}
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

	writeEmptyFile(c.F.X8Out)
	writeEmptyFile(c.F.X8URLsOut)

	if c.SkipX8 {
		logger.Skip("Skipping x8 (--skip-x8)")
		c.markStepCompleteIfNoFailure("param_discovery")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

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
	if c.cancelled() {
		return flowkit.StepResult{Cancelled: true}
	}

	if len(x8Targets) == 0 {
		logger.Warning("No targets found for parameter discovery — skipping x8")
		c.markStepCompleteIfNoFailure("param_discovery")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	// Write targets to x8InputFile
	if err := writeX8Input(x8InputFile, x8Targets); err != nil {
		if !c.cancelled() {
			c.markStepFailedSafe("param_discovery", err)
			logger.Error("Failed to prepare x8 input: %v", err)
		}
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	runX8AndPersistResults(c, x8InputFile)

	c.markStepCompleteIfNoFailure("param_discovery")
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

func runX8AndPersistResults(c *Ctx, x8InputFile string) {
	logger.ToolStart("x8")
	paramWordlist := resolveX8ParamWordlist(c)

	var x8Skipped bool
	x8Err := runWithSkip(c, "x8", func(sCtx context.Context) error {
		return c.Tb.RunX8WithWordlist(sCtx, x8InputFile, c.F.X8Out, paramWordlist)
	})
	if x8Err != nil {
		if x8Err == ErrToolSkipped {
			x8Skipped = true
		} else if !c.cancelled() {
			c.markStepFailedSafe("param_discovery", x8Err)
			logger.Warning("x8 failed: %v", x8Err)
		}
	}
	if c.cancelled() {
		return
	}

	if x8Err == nil {
		runX8BodyDiscoveryPass(c, paramWordlist)
	}
	if (x8Err != nil && !x8Skipped) || !utils.FileExists(c.F.X8Out) {
		return
	}
	count := convertX8ToURLs(c.F.X8Out, c.F.X8URLsOut)
	var stored int
	if c.ScanID > 0 {
		stored = storeX8ParamCounts(c.ScanID, c.F.X8Out)
	}
	label := ""
	if x8Skipped {
		label = " (partial)"
	}
	if count > 0 || x8Skipped {
		logger.Result(count, "hidden parameters discovered%s", label)
	}
	if stored > 0 {
		logger.Info("Stored x8 param counts for %d URLs%s", stored, label)
	}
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
	targetCap := x8TargetCap(c)
	candidates := collectX8TargetsWithLimit(c, targetCap*4)
	if len(candidates) == 0 || c == nil || c.Tb == nil || c.F.X8PrecheckOut == "" || c.cancelled() {
		if len(candidates) > targetCap {
			return candidates[:targetCap]
		}
		return candidates
	}

	precheckIn := c.F.X8Input + ".precheck.tmp"
	if err := writeX8Input(precheckIn, candidates); err != nil {
		if len(candidates) > targetCap {
			return candidates[:targetCap]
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
			live = rankAndCapX8Targets(live, targetCap)
			if len(live) > 0 {
				logger.Info("Selected %d confirmed-live endpoints for x8 parameter discovery", len(live))
				return live
			}
		}
	}

	if len(candidates) > targetCap {
		return candidates[:targetCap]
	}
	return candidates
}

func x8TargetCap(c *Ctx) int {
	if c != nil && c.Tb != nil {
		return c.Tb.X8MaxTargets()
	}
	if c != nil && c.Cfg != nil && c.Cfg.Tools.X8.MaxTargets > 0 {
		return c.Cfg.Tools.X8.MaxTargets
	}
	return paramDiscoveryCap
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
		"/api/", "/api", "/v1/", "/v2/", "/v3/", "/v4/", "/rest/", "/graphql", "/json",
		"/login", "/register", "/auth", "/oauth", "/sso", "/saml", "/token",
		"/search", "/query", "/download", "/upload", "/file", "/admin", "/panel",
		"/debug", "/config", "/webhook", "/callback", "/export", "/import",
		"/report", "/invoice", "/user", "/account", "/profile", "/settings",
		"/dashboard", "/internal", "/reset", "/forgot", "/verify", "/redirect",
		"/proxy", "/fetch", "/preview", "/render",
	}

	// Include Katana form & XHR routes directly when available.
	if c != nil && c.F.KatanaOut != "" {
		if katanaJSONL := c.F.KatanaOut + ".jsonl"; utils.FileExists(katanaJSONL) {
			if items, kErr := ingest.ParseKatanaJSONL(katanaJSONL, c.Domain); kErr == nil {
				for _, it := range items {
					if u, pErr := url.Parse(it.Endpoint.URL); pErr == nil && c.urlInScope(u) {
						dedupKey := u.Scheme + "://" + u.Host + u.Path
						if !seen[dedupKey] {
							seen[dedupKey] = true
							endpoints = append(endpoints, it.Endpoint.URL)
						}
					}
				}
			}
		}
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
	removeFileIfExists(c.F.OpenRedirectCandidates)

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

	// Retain parameterized open-redirect targets discovered pre-redirect so
	// downstream DAST does not lose redirect inputs after landing-page resolution.
	collectPreRedirectOpenRedirectCandidates(c)

	// ROI metadata enrichment (capped at per-host 5 and total metadataHostCap=250)
	enrichROIMetadata(c)

	c.markStepCompleteIfNoFailure("url_consolidation")
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

// liveCheckConsolidatedURLs runs the httpx JSONL URL live-check, extracts
// scoped plain URLs into c.F.AllURLsLive for downstream tools, and falls back
// to raw URLs only when no live output was produced in this invocation.
func liveCheckConsolidatedURLs(c *Ctx) (urlCheckSkipped, usedFallback bool) {
	rawCount2, _ := utils.CountFileLines(c.F.AllURLsRaw)
	logger.FileDebug("httpx_url_check input: %s (%d URLs) json=%s out=%s",
		c.F.AllURLsRaw, rawCount2, c.F.AllURLsLiveJSON, c.F.AllURLsLive)
	if rawCount2 == 0 {
		removeFileIfExists(c.F.AllURLsLiveJSON)
		writeEmptyFile(c.F.AllURLsLive)
		logger.ToolSkip("httpx", "no targets")
		return false, false
	}

	// Remove stale files so existence/non-empty checks below reflect only output
	// written during this run, independent of filesystem timestamp resolution.
	removeFileIfExists(c.F.AllURLsLive)
	removeFileIfExists(c.F.AllURLsLiveJSON)

	logger.ToolStart("httpx")
	err := runWithSkip(c, "httpx (URL check)", func(sCtx context.Context) error {
		return c.Tb.RunHttpxURLCheckJSON(sCtx, c.F.AllURLsRaw, c.F.AllURLsLiveJSON)
	})
	if err != nil {
		if err == ErrToolSkipped {
			urlCheckSkipped = true
		} else if !c.cancelled() {
			c.markStepFailedSafe("url_consolidation", err)
			logger.Warning("URL live-check failed: %v", err)
		}
		if info, statErr := os.Stat(c.F.AllURLsLiveJSON); statErr == nil && info.Size() > 0 {
			if liveCount, exErr := extractLiveURLsFromHttpxJSON(c, c.F.AllURLsLiveJSON, c.F.AllURLsLive); exErr == nil && liveCount > 0 {
				logger.Success("  %d partial live URLs recovered", liveCount)
				return urlCheckSkipped, false
			}
		}
		// Fallback: use raw URLs if live-check fails/is skipped and no live output
		// was recovered in this run.
		if !utils.FileExists(c.F.AllURLsLive) {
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
// Non-404/410 live responses are ordered before parameterized 404s, while plain
// unparameterized 404/410 ghosts are dropped when live URLs exist so downstream
// DAST/Dalfox/ROI budgets focus on real application endpoints.
func extractLiveURLsFromHttpxJSON(c *Ctx, jsonPath, outPath string) (int, error) {
	inFile, err := os.Open(jsonPath)
	if err != nil {
		return 0, err
	}
	defer inFile.Close()

	var priorityURLs []string
	var fallback404ParamURLs []string
	var fallbackPlain404URLs []string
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
		if res.StatusCode == 404 || res.StatusCode == 410 {
			if parsed.RawQuery != "" {
				fallback404ParamURLs = append(fallback404ParamURLs, rawURL)
			} else {
				fallbackPlain404URLs = append(fallbackPlain404URLs, rawURL)
			}
			continue
		}
		priorityURLs = append(priorityURLs, rawURL)
	}
	if err := scanner.Err(); err != nil {
		logger.Warning("httpx JSONL scanner error in %s: %v", jsonPath, err)
	}
	urls := make([]string, 0, len(priorityURLs)+len(fallback404ParamURLs))
	urls = append(urls, priorityURLs...)
	urls = append(urls, fallback404ParamURLs...)
	if len(urls) == 0 {
		urls = fallbackPlain404URLs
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
	if !usedFallback && utils.FileExists(c.F.AllURLsLiveJSON) {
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
	if count, err := metadata.CollectURLMetadataWithOptions(c.GoCtx, c.ScanID, metaTargets, c.metadataCollectorOptions()); err != nil {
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

	var ffufSkipped, ffufTimedOut bool
	ffufErr := runWithSkip(c, "ffuf", func(sCtx context.Context) error {
		if err := fuzzAllHostsWithFfuf(c, sCtx, liveHosts, &allResults, &resultsMu); err != nil {
			return err
		}
		fuzzTopHostsExtensions(c, sCtx, liveHosts, ffufHostConcurrency(c, len(liveHosts)), &allResults, &resultsMu)
		return nil
	})
	resultsMu.Lock()
	resultsSnapshot := slices.Clone(allResults)
	resultsMu.Unlock()

	if ffufErr != nil {
		if ffufErr == ErrToolSkipped {
			ffufSkipped = true
		} else if errors.Is(ffufErr, context.DeadlineExceeded) && !c.cancelled() {
			ffufTimedOut = true
			logger.Warning("ffuf time budget elapsed — keeping %d partial results", len(resultsSnapshot))
		} else if !c.cancelled() {
			c.markStepFailedSafe("dir_fuzzing", ffufErr)
			logger.Warning("ffuf failed: %v", ffufErr)
		}
	} else {
		logger.ToolDone("ffuf")
	}

	writeFfufOutputs(c, resultsSnapshot)

	if c.ScanID > 0 && utils.FileExists(c.F.FfufOut) {
		count, err := ingest.ParseFfufOutput(c.ScanID, c.F.FfufOut)
		if err != nil {
			logger.Warning("Failed to parse ffuf results: %v", err)
		} else {
			c.FfufTotalFindings = count
			label := ""
			if ffufSkipped || ffufTimedOut {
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
	if c == nil {
		return nil
	}
	liveHosts, _ := utils.ReadNonEmptyLines(c.F.HttpxLiveHosts)
	liveHosts = rankLiveHosts(c.ScanID, liveHosts)
	capLimit := ffufHostCap
	if c.Tb != nil {
		capLimit = c.Tb.FfufMaxHosts()
	} else if c.Cfg != nil && c.Cfg.Tools.Ffuf.MaxHosts > 0 {
		capLimit = c.Cfg.Tools.Ffuf.MaxHosts
	}
	if capLimit > 0 && len(liveHosts) > capLimit {
		liveHosts = liveHosts[:capLimit]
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
	const minFfufHostBudget = 30 * time.Second
	if perHostBudget < minFfufHostBudget {
		perHostBudget = minFfufHostBudget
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

	baseDirsByHost := collectDiscoveredBaseDirs(c)

	jobs := make(chan string, len(liveHosts))
	for _, host := range liveHosts {
		jobs <- host
	}
	close(jobs)

	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstHostErr error
	var succeededHosts, failedHosts int

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for host := range jobs {
				if stepCtx.Err() != nil {
					return
				}
				hostErr := runFfufHostBudgeted(c, stepCtx, host, perHostBudget, baseDirsByHost[strings.ToLower(hostFromRawURL(host))], ffufRateForHost(c, host, workers), allResults, resultsMu)
				errMu.Lock()
				if hostErr == nil {
					succeededHosts++
				} else if stepCtx.Err() == nil && !errors.Is(hostErr, context.DeadlineExceeded) {
					failedHosts++
					if firstHostErr == nil {
						firstHostErr = hostErr
					}
				}
				errMu.Unlock()
			}
		}()
	}
	wg.Wait()
	if stepCtx.Err() != nil {
		return stepCtx.Err()
	}
	if succeededHosts == 0 && failedHosts > 0 {
		return fmt.Errorf("ffuf failed on all %d hosts: %w", failedHosts, firstHostErr)
	}
	return nil
}

func runFfufHostBudgeted(c *Ctx, stepCtx context.Context, host string, perHostBudget time.Duration, baseDirs []string, maxRate int, allResults *[]localFfufResult, resultsMu *sync.Mutex) error {
	hostCtx, hostCancel := context.WithTimeout(stepCtx, perHostBudget)
	defer hostCancel()

	rootCtx := hostCtx
	var rootCancel context.CancelFunc
	if len(baseDirs) > 0 {
		dirReserve := perHostBudget * 35 / 100
		if dirReserve < 10*time.Second && perHostBudget > 20*time.Second {
			dirReserve = 10 * time.Second
		}
		if rootBudget := perHostBudget - dirReserve; rootBudget > 0 {
			rootCtx, rootCancel = context.WithTimeout(hostCtx, rootBudget)
		}
	}
	rootErr := fuzzSingleHost(c, rootCtx, host, maxRate, allResults, resultsMu)
	if rootCancel != nil {
		rootCancel()
	}
	fuzzHostBaseDirs(c, hostCtx, host, baseDirs, maxRate, allResults, resultsMu)
	return rootErr
}

// fuzzSingleHost fuzzes one host root (/FUZZ) and retains partial JSON hits even on error/timeout.
func fuzzSingleHost(c *Ctx, stepCtx context.Context, host string, maxRate int, allResults *[]localFfufResult, resultsMu *sync.Mutex) error {
	return fuzzURLWithFfuf(c, stepCtx, buildFfufRootURL(host), nil, maxRate, allResults, resultsMu)
}

func buildFfufRootURL(host string) string {
	target := strings.TrimSpace(host)
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "https://" + target
	}
	if parsed, err := url.Parse(target); err == nil && parsed.Scheme != "" && parsed.Host != "" {
		return parsed.Scheme + "://" + parsed.Host + "/FUZZ"
	}
	if !strings.HasSuffix(target, "/") {
		target += "/"
	}
	return target + "FUZZ"
}

func fuzzURLWithFfuf(c *Ctx, stepCtx context.Context, targetURL string, extensions []string, maxRate int, allResults *[]localFfufResult, resultsMu *sync.Mutex) error {
	if stepCtx.Err() != nil {
		return stepCtx.Err()
	}
	maxTimeSec := 0
	if dl, ok := stepCtx.Deadline(); ok {
		remaining := time.Until(dl)
		if remaining <= time.Second {
			return context.DeadlineExceeded
		}
		if rem := int(remaining.Seconds()) - 2; rem > 0 {
			maxTimeSec = rem
		} else {
			maxTimeSec = 1
		}
	}

	tmpFfuf, tmpErr := os.CreateTemp(filepath.Dir(c.F.FfufOut), "ffuf_tmp_*.json")
	if tmpErr != nil {
		logger.Warning("ffuf: cannot create temp output file: %v", tmpErr)
		return tmpErr
	}
	tmpFfufOut := tmpFfuf.Name()
	tmpFfuf.Close() // ffuf manages the file itself
	defer os.Remove(tmpFfufOut)

	logger.FileDebug("ffuf input: target=%s wordlist=%s rate=%d maxtime=%ds exts=%v out=%s",
		targetURL, c.WordlistPath, maxRate, maxTimeSec, extensions, tmpFfufOut)

	var err error
	if len(extensions) > 0 || maxTimeSec > 0 {
		err = c.Tb.RunFfufJob(stepCtx, targetURL, c.WordlistPath, extensions, tmpFfufOut, maxRate, maxTimeSec)
	} else {
		err = c.Tb.RunFfufWithFUZZRate(stepCtx, targetURL, c.WordlistPath, tmpFfufOut, maxRate)
	}

	// Preserve any flushed partial results even when ffuf exits non-zero or times out,
	// unless the entire scan was cancelled.
	if utils.FileExists(tmpFfufOut) && !c.cancelled() {
		appendFfufResults(tmpFfufOut, allResults, resultsMu)
	}
	if err != nil && stepCtx.Err() == nil {
		logger.Warning("ffuf failed on host %s: %v", targetURL, err)
	} else if err != nil && errors.Is(stepCtx.Err(), context.DeadlineExceeded) {
		logger.FileDebug("ffuf per-host budget exhausted on %s", targetURL)
	}
	return err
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

var jsStopwordTokens = map[string]bool{
	"jquery": true, "bootstrap": true, "react": true, "react-dom": true,
	"vue": true, "angular": true, "moment": true, "lodash": true,
	"underscore": true, "chart": true, "chartjs": true, "d3": true,
	"analytics": true, "gtm": true, "google-analytics": true, "ads": true,
	"tracking": true, "fontawesome": true, "recaptcha": true,
	"polyfill": true, "vendor": true, "swagger-ui": true, "node_modules": true,
}

// isUsefulJSURL checks if a URL is a JavaScript file and filters out common
// third-party library bundles on path-segment/filename boundaries so first-party
// names like "revenue.js" or "cloud3.js" are never falsely dropped.
func isUsefulJSURL(raw string) bool {
	if !isJavaScriptURL(raw) {
		return false
	}

	uStr := extractPrimaryURL(raw)
	if idx := strings.IndexAny(uStr, "?#"); idx >= 0 {
		uStr = uStr[:idx]
	}
	lower := strings.ToLower(uStr)
	if strings.Contains(lower, "/node_modules/") {
		return false
	}
	if parsed, err := url.Parse(lower); err == nil {
		lower = parsed.Path
	}

	base := filepath.Base(lower)
	for _, ext := range []string{".js.map", ".mjs", ".cjs", ".js"} {
		base = strings.TrimSuffix(base, ext)
	}
	for _, seg := range strings.Split(lower, "/") {
		if jsStopwordTokens[seg] {
			return false
		}
	}
	for _, tok := range strings.FieldsFunc(base, func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	}) {
		if jsStopwordTokens[tok] {
			return false
		}
	}
	return true
}

// isJavaScriptURL returns true when the URL path ends in .js, .mjs, .cjs, or .js.map,
// ignoring query strings and fragments.
func isJavaScriptURL(raw string) bool {
	raw = extractPrimaryURL(raw)
	if raw == "" {
		return false
	}
	if idx := strings.IndexAny(raw, "?#"); idx >= 0 {
		raw = raw[:idx]
	}
	lower := strings.ToLower(raw)
	return strings.HasSuffix(lower, ".js") ||
		strings.HasSuffix(lower, ".mjs") ||
		strings.HasSuffix(lower, ".cjs") ||
		strings.HasSuffix(lower, ".js.map")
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

func harvestLateSubdomainsFromFiles(c *Ctx, files []string, source string) {
	if c == nil || c.Domain == "" || c.cancelled() {
		return
	}
	seen := make(map[string]bool)
	var discovered []string
	for _, fPath := range files {
		if !utils.FileExists(fPath) {
			continue
		}
		f, err := os.Open(fPath)
		if err != nil {
			continue
		}
		sc := utils.NewLargeScanner(f)
		for sc.Scan() {
			raw := extractPrimaryURL(sc.Text())
			if raw == "" {
				continue
			}
			if parsed, pErr := url.Parse(raw); pErr == nil && parsed.Hostname() != "" {
				h := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
				if h != "" && !seen[h] && utils.ValidateDomain(h) == nil && c.hostInScope(h) {
					seen[h] = true
					discovered = append(discovered, h)
				}
			}
		}
		_ = f.Close()
	}
	newSubs := filterNewConsolidatedSubs(c, discovered)
	if len(newSubs) == 0 {
		return
	}
	logger.Result(len(newSubs), "new in-scope subdomains harvested from %s URLs", source)
	if c.ScanID > 0 {
		_ = database.AddSubdomains(c.ScanID, newSubs, source)
	}
	if c.Tb == nil {
		appendLinesToFile(c.F.ConsolidatedSubs, newSubs)
		syncDBSubdomainsToConsolidated(c)
		return
	}
	tmpPrefix := c.F.ConsolidatedSubs + "." + source
	inPath := tmpPrefix + ".subs.tmp"
	outPath := tmpPrefix + ".httpx.tmp"
	livePath := tmpPrefix + ".live.tmp"
	defer removeFileIfExists(inPath)
	defer removeFileIfExists(outPath)
	defer removeFileIfExists(livePath)
	reprobeSubdomainsWithHttpx(c, newSubs, inPath, outPath, livePath, source)
	syncDBSubdomainsToConsolidated(c)
}

func collectDiscoveredBaseDirs(c *Ctx) map[string][]string {
	result := make(map[string][]string)
	if c == nil {
		return result
	}
	dirCap := 3
	if c.Tb != nil {
		dirCap = c.Tb.FfufBaseDirCap()
	} else if c.Cfg != nil && c.Cfg.Tools.Ffuf.BaseDirCap > 0 {
		dirCap = c.Cfg.Tools.Ffuf.BaseDirCap
	}
	if dirCap <= 0 {
		return result
	}
	seenPerHost := make(map[string]map[string]bool)
	sources := []string{c.F.KatanaOut, c.F.GospiderOut, c.F.WaybackOut, c.F.GauOut}
	for _, src := range sources {
		scanFileForBaseDirs(c, src, dirCap, seenPerHost, result)
	}
	return result
}

func scanFileForBaseDirs(c *Ctx, src string, dirCap int, seenPerHost map[string]map[string]bool, result map[string][]string) {
	if !utils.FileExists(src) {
		return
	}
	f, err := os.Open(src)
	if err != nil {
		return
	}
	defer f.Close()

	staticExts := getStaticExtensions()
	sc := utils.NewLargeScanner(f)
	for sc.Scan() {
		raw := extractPrimaryURL(sc.Text())
		if raw == "" {
			continue
		}
		parsed, pErr := url.Parse(raw)
		if pErr != nil || parsed.Hostname() == "" || !c.urlInScope(parsed) {
			continue
		}
		hostLower := strings.ToLower(parsed.Hostname())
		if len(result[hostLower]) >= dirCap {
			continue
		}
		segs := strings.Split(strings.Trim(parsed.Path, "/"), "/")
		if len(segs) < 1 || segs[0] == "" {
			continue
		}
		if len(segs) == 1 && !strings.HasSuffix(parsed.Path, "/") && strings.Contains(segs[0], ".") {
			continue
		}
		if idx := strings.LastIndex(segs[0], "."); idx >= 0 && staticExts[strings.ToLower(segs[0][idx:])] {
			continue
		}
		dirPath := "/" + segs[0] + "/FUZZ"
		if seenPerHost[hostLower] == nil {
			seenPerHost[hostLower] = make(map[string]bool)
		}
		if !seenPerHost[hostLower][dirPath] {
			seenPerHost[hostLower][dirPath] = true
			result[hostLower] = append(result[hostLower], dirPath)
		}
	}
}

func fuzzHostBaseDirs(c *Ctx, stepCtx context.Context, host string, dirSuffixes []string, maxRate int, allResults *[]localFfufResult, resultsMu *sync.Mutex) {
	if len(dirSuffixes) == 0 || stepCtx.Err() != nil {
		return
	}
	root := strings.TrimSuffix(buildFfufRootURL(host), "/FUZZ")
	for _, suffix := range dirSuffixes {
		if stepCtx.Err() != nil {
			return
		}
		_ = fuzzURLWithFfuf(c, stepCtx, root+suffix, nil, maxRate, allResults, resultsMu)
	}
}

func fuzzTopHostsExtensions(c *Ctx, sCtx context.Context, liveHosts []string, workers int, allResults *[]localFfufResult, resultsMu *sync.Mutex) {
	if c == nil || c.Tb == nil || len(liveHosts) == 0 || sCtx.Err() != nil {
		return
	}
	exts := c.Tb.FfufExtensions()
	if len(exts) == 0 {
		return
	}
	topN := min(15, len(liveHosts))
	extCtx, cancel := context.WithTimeout(sCtx, 15*time.Minute)
	defer cancel()
	perHost := 90 * time.Second
	logger.SubStep("Running targeted extension fuzzing (%s) across top %d hosts...", strings.Join(exts, ","), topN)
	for _, host := range liveHosts[:topN] {
		if extCtx.Err() != nil {
			return
		}
		hCtx, hCancel := context.WithTimeout(extCtx, perHost)
		maxRate := ffufRateForHost(c, host, max(1, workers))
		_ = fuzzURLWithFfuf(c, hCtx, buildFfufRootURL(host), exts, maxRate, allResults, resultsMu)
		hCancel()
	}
}

func runX8BodyDiscoveryPass(c *Ctx, paramWordlist string) {
	if c == nil || c.Tb == nil || !c.Tb.X8BodyDiscoveryEnabled() || c.cancelled() {
		return
	}
	targets := collectX8BodyTargets(c, 30)
	if len(targets) == 0 {
		return
	}
	bodyIn := c.F.X8Input + ".body.tmp"
	bodyOut := c.F.X8Out + ".body.tmp"
	if err := writeX8Input(bodyIn, targets); err != nil {
		return
	}
	defer removeFileIfExists(bodyIn)
	defer removeFileIfExists(bodyOut)
	writeEmptyFile(bodyOut)

	logger.SubStep("Running x8 POST body parameter discovery on %d form/API endpoints...", len(targets))
	_ = runWithSkip(c, "x8 (POST body)", func(sCtx context.Context) error {
		return c.Tb.RunX8BodyWithWordlist(sCtx, bodyIn, bodyOut, paramWordlist, "urlencode")
	})
	if !utils.FileExists(bodyOut) {
		return
	}
	mergeX8JSONFiles(c.F.X8Out, bodyOut)
}

func collectX8BodyTargets(c *Ctx, limit int) []string {
	if c == nil || limit <= 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	addTarget := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" || seen[u] || len(out) >= limit {
			return
		}
		if parsed, err := url.Parse(u); err == nil && c.urlInScope(parsed) {
			seen[u] = true
			out = append(out, u)
		}
	}
	appendKatanaBodyTargets(c, addTarget)
	if len(out) < limit {
		appendX8HeuristicBodyTargets(c, addTarget)
	}
	return out
}

func appendKatanaBodyTargets(c *Ctx, addTarget func(string)) {
	katanaJSONL := c.F.KatanaOut + ".jsonl"
	if !utils.FileExists(katanaJSONL) {
		return
	}
	items, err := ingest.ParseKatanaJSONL(katanaJSONL, c.Domain)
	if err != nil {
		return
	}
	for _, it := range items {
		if it.HasBody || strings.EqualFold(it.Endpoint.Source, "katana-form") {
			addTarget(it.Endpoint.URL)
		}
	}
}

func appendX8HeuristicBodyTargets(c *Ctx, addTarget func(string)) {
	if !utils.FileExists(c.F.X8Input) {
		return
	}
	lines, err := utils.ReadNonEmptyLines(c.F.X8Input)
	if err != nil {
		return
	}
	for _, l := range lines {
		if isLikelyBodyURL(l) {
			addTarget(l)
		}
	}
}

func isLikelyBodyURL(raw string) bool {
	lower := strings.ToLower(raw)
	for _, marker := range []string{"/api", "login", "auth", "graphql", "submit", "create", "update"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func mergeX8JSONFiles(primaryPath, bodyPath string) {
	bodyData, err := os.ReadFile(bodyPath)
	if err != nil || len(bodyData) == 0 {
		return
	}
	bodyResults := parseX8Results(bodyData)
	if len(bodyResults) == 0 {
		return
	}
	var combined []x8Result
	if primaryData, pErr := os.ReadFile(primaryPath); pErr == nil && len(primaryData) > 0 {
		combined = append(combined, parseX8Results(primaryData)...)
	}
	combined = dedupeX8Results(append(combined, bodyResults...))
	if encoded, mErr := json.Marshal(combined); mErr == nil {
		_ = os.WriteFile(primaryPath, encoded, 0644)
	}
}

var redirectParamNames = map[string]bool{
	"next": true, "url": true, "redirect": true, "redirect_uri": true,
	"redirect_url": true, "return": true, "return_to": true, "returnto": true,
	"dest": true, "destination": true, "continue": true, "target": true,
	"out": true, "view": true, "callback": true, "goto": true, "to": true,
	"forward": true, "r": true, "u": true,
}

func collectPreRedirectOpenRedirectCandidates(c *Ctx) {
	if c == nil || c.F.OpenRedirectCandidates == "" {
		return
	}
	seen := make(map[string]bool)
	var cands []string
	checkURL := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			return
		}
		parsed, err := url.Parse(raw)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.RawQuery == "" || !c.urlInScope(parsed) {
			return
		}
		for k := range parsed.Query() {
			if redirectParamNames[strings.ToLower(strings.TrimSpace(k))] {
				seen[raw] = true
				cands = append(cands, raw)
				return
			}
		}
	}

	scanRawURLsForRedirects(c.F.AllURLsRaw, checkURL)
	scanHttpxChainsForRedirects(c.F.AllURLsLiveJSON, checkURL)
	if len(cands) > 0 {
		writeStringLinesFile(c.F.OpenRedirectCandidates, cands)
	} else {
		removeFileIfExists(c.F.OpenRedirectCandidates)
	}
}

func scanRawURLsForRedirects(path string, checkURL func(string)) {
	if !utils.FileExists(path) {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := utils.NewLargeScanner(f)
	for sc.Scan() {
		checkURL(extractPrimaryURL(sc.Text()))
	}
}

func scanHttpxChainsForRedirects(path string, checkURL func(string)) {
	if !utils.FileExists(path) {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := utils.NewLargeScanner(f)
	for sc.Scan() {
		var res ingest.HttpxResult
		if json.Unmarshal(sc.Bytes(), &res) != nil {
			continue
		}
		checkURL(res.Input)
		for _, ch := range res.Chain {
			checkURL(ch.RequestURL)
		}
	}
}
