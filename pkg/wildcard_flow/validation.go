// Phase 2 — Validation & Probing (Steps 6–10)
//
// Validates discovered assets through DNS resolution, HTTP probing,
// TLS analysis, and port scanning.
//
//  6. Consolidation & DNS Resolution (DNSx)
//  7. DNS Brute-force (ShuffleDNS) [Optional]
//  8. Port Scanning (Naabu) [Optional]
//  9. Live Web Server Probing (Httpx)
//  10. TLS Certificate Analysis (tlsx) + host metadata enrichment [Optional]
package wildcard_flow

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"net"
	neturl "net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/flowkit"
	"github.com/vishnu303/argus/pkg/ingest"
	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/metadata"
	"github.com/vishnu303/argus/utils"
)

// ─────────────────────────────────────────────────────────────
// Step 6 — Consolidation & DNS Resolution
// ─────────────────────────────────────────────────────────────

// stepDNSConsolidation merges all passive sources and resolves them with DNSx.
// Returns true if the scan should be cancelled.
func stepDNSConsolidation(c *Ctx) flowkit.StepResult {
	if skipped, cancelled := c.resumeOrSkip("dns_resolution", "Step 6: Subdomain Consolidation & DNS Validation"); skipped {
		return flowkit.StepResult{Cancelled: cancelled}
	}
	writeEmptyFile(c.F.DnsxOut)

	passiveSources := existingFiles(
		c.F.SubfinderOut,
		c.F.AssetfinderOut,
		c.F.Sublist3rOut,
		c.F.AmassOut,
		c.F.GithubSubsOut,
		c.F.UncoverHostsOut, // hostnames extracted from uncover.json in Step 5
	)
	var sourceNames []string
	for _, p := range passiveSources {
		sourceNames = append(sourceNames, filepath.Base(p))
	}
	logger.FileDebug("dns_consolidation: %d passive source files available (%s)", len(passiveSources), strings.Join(sourceNames, ", "))
	if err := utils.MergeAndDeduplicate(passiveSources, c.F.ConsolidatedSubs); err != nil {
		c.markStepFailedSafe("dns_resolution", err)
		logger.Error("Failed to consolidate: %v", err)
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	// Canonicalize casing first: tool outputs mix upper/lowercase and
	// MergeAndDeduplicate is case-sensitive, so "A.example.com" and
	// "a.example.com" would otherwise survive as distinct subdomains.
	if err := utils.MapFileLines(c.F.ConsolidatedSubs, strings.ToLower); err != nil {
		c.markStepFailedSafe("dns_resolution", err)
		logger.Error("Failed to normalize subdomain casing: %v", err)
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	// Filter out invalid domains and ensure they pass active scope rules
	_ = utils.FilterFileLines(c.F.ConsolidatedSubs, func(line string) bool {
		line = strings.ToLower(strings.TrimSpace(line))
		if utils.ValidateDomain(line) != nil {
			return false
		}
		return c.hostInScope(line)
	})

	subCount, _ := utils.CountFileLines(c.F.ConsolidatedSubs)
	logger.Result(subCount, "unique subdomains consolidated")
	logger.FileDebug("consolidated subs total: %d -> %s", subCount, c.F.ConsolidatedSubs)

	// Apply scope filtering (removes out-of-scope subdomains before DNS resolution)
	if c.ScopeFilter != nil || c.Domain != "" {
		if err := utils.FilterFileLines(c.F.ConsolidatedSubs, c.hostInScope); err == nil {
			afterCount, _ := utils.CountFileLines(c.F.ConsolidatedSubs)
			if filtered := subCount - afterCount; filtered > 0 {
				logger.Info("Scope filter: removed %d out-of-scope subdomains", filtered)
				logger.FileDebug("scope filter: %d -> %d subdomains", subCount, afterCount)
			}
		}
	}

	// Purge out-of-scope / unconsolidated subdomains from the DB
	syncDBSubdomainsToConsolidated(c)

	subCount, _ = utils.CountFileLines(c.F.ConsolidatedSubs)
	if subCount == 0 {
		logger.Warning("No valid in-scope subdomains found for target %s — skipping dependent steps", c.Domain)
		c.markStepCompleteIfNoFailure("dns_resolution")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	// Sync consolidated subdomains to DB
	if c.ScanID > 0 {
		if count, err := ingest.ParseSubdomainsFile(c.ScanID, c.F.ConsolidatedSubs, "consolidated"); err != nil {
			c.markStepFailedSafe("dns_resolution", err)
			logger.Warning("Failed to sync consolidated subdomains to database: %v", err)
		} else {
			logger.FileDebug("synced %d consolidated subdomains to database", count)
		}
	}

	logger.ToolStart("dnsx")
	logger.FileDebug("dnsx input: %s (%d lines) out=%s", c.F.ConsolidatedSubs, subCount, c.F.DnsxOut)

	var dnsxSkipped bool
	if err := runWithSkip(c, "dnsx", func(sCtx context.Context) error {
		return c.Tb.RunDnsx(sCtx, c.F.ConsolidatedSubs, c.F.DnsxOut, c.ResolversPath)
	}); err != nil {
		if err == ErrToolSkipped {
			dnsxSkipped = true
		} else {
			c.markStepFailedSafe("dns_resolution", err)
			logger.ToolFail("dnsx", err.Error())
		}
	}

	if utils.FileExists(c.F.DnsxOut) {
		c.purgeExcludedDNSxIPs()
		uniqueHosts, _ := utils.CountUniqueDNSxHosts(c.F.DnsxOut)
		resolvedCount, _ := utils.CountFileLines(c.F.DnsxOut)
		label := ""
		if dnsxSkipped {
			label = " (partial)"
		}
		logger.Result(uniqueHosts, "hosts resolved (%d DNS records)%s", resolvedCount, label)
		logger.FileDebug("dnsx output: %d hosts (%d resolved records) -> %s", uniqueHosts, resolvedCount, c.F.DnsxOut)
	}

	c.markStepCompleteIfNoFailure("dns_resolution")
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

// ─────────────────────────────────────────────────────────────
// Step 7 — DNS Brute-force (ShuffleDNS)
// ─────────────────────────────────────────────────────────────

// stepDNSBruteforce runs ShuffleDNS when a dns-wordlist is provided.
// Returns true if the scan should be cancelled.
func stepDNSBruteforce(c *Ctx) flowkit.StepResult {
	if skipped, cancelled := c.resumeOrSkip("dns_bruteforce", "Step 7: DNS Brute-force (ShuffleDNS)"); skipped {
		return flowkit.StepResult{Cancelled: cancelled}
	}

	if c.SkipShuffleDNS {
		logger.Skip("Skipping ShuffleDNS (--skip-shuffledns)")
		logger.FileDebug("shuffledns skipped via --skip-shuffledns flag")
		c.markStepCompleteIfNoFailure("dns_bruteforce")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	if c.DNSWordlistPath == "" {
		if autoWl := config.ResolveSecListFile("Discovery/DNS/subdomains-top1million-5000.txt"); autoWl != "" {
			c.DNSWordlistPath = autoWl
			logger.Info("Auto-detected SecLists DNS wordlist for ShuffleDNS: %s", autoWl)
		} else {
			logger.Skip("Skipping DNS Brute-Force (no wordlist — run 'argus setup')")
			logger.Info("Use --dns-wordlist or run 'argus setup' to install SecLists")
			logger.FileDebug("shuffledns skipped: no --dns-wordlist provided and SecLists not found on device")
			c.markStepCompleteIfNoFailure("dns_bruteforce")
			return flowkit.StepResult{Cancelled: c.cancelled()}
		}
	}

	writeEmptyFile(c.F.ShufflednsOut)

	// Validate DNS wordlist exists (may be a default config path like seclists)
	if !utils.FileExists(c.DNSWordlistPath) {
		logger.Warning("DNS wordlist not found: %s", c.DNSWordlistPath)
		logger.Info("Install seclists (apt install seclists / pacman -S seclists) or provide a valid --dns-wordlist path")
		logger.FileDebug("shuffledns skipped: wordlist does not exist at %s", c.DNSWordlistPath)
		c.markStepCompleteIfNoFailure("dns_bruteforce")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	if c.ResolversPath != "" && !utils.FileExists(c.ResolversPath) {
		// Resolvers file was explicitly provided but doesn't exist
		logger.Warning("Resolvers file not found: %s", c.ResolversPath)
		logger.Info("Provide a valid --resolvers file path")
		logger.FileDebug("shuffledns skipped: resolvers file does not exist at %s", c.ResolversPath)
		c.markStepCompleteIfNoFailure("dns_bruteforce")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	logger.ToolStart("ShuffleDNS")
	logger.FileDebug("shuffledns input: domain=%s wordlist=%s resolvers=%s out=%s",
		c.Domain, c.DNSWordlistPath, c.ResolversPath, c.F.ShufflednsOut)

	var shufflednsSkipped bool
	var beforeMerge int
	var newCount int
	err := runWithSkip(c, "shuffledns", func(sCtx context.Context) error {
		return c.Tb.RunShuffleDNS(sCtx, c.Domain, c.DNSWordlistPath, c.ResolversPath, c.F.ShufflednsOut)
	})
	if err != nil {
		if err == ErrToolSkipped {
			shufflednsSkipped = true
		} else {
			c.markStepFailedSafe("dns_bruteforce", err)
			logger.ToolFail("ShuffleDNS", err.Error())
		}
	}

	if (err == nil || shufflednsSkipped) && utils.FileExists(c.F.ShufflednsOut) {
		// Scope-filter the raw brute-force output (complete or partial on skip)
		// before merge AND before DB ingest.
		c.filterSubsToScope(c.F.ShufflednsOut)
		beforeMerge, _ = utils.CountFileLines(c.F.ConsolidatedSubs)
		// Merge brute-forced subs back into the consolidated list
		if err := utils.MergeAndDeduplicate(
			[]string{c.F.ConsolidatedSubs, c.F.ShufflednsOut},
			c.F.ConsolidatedSubs,
		); err != nil {
			logger.Warning("Failed to merge brute-force results: %v", err)
		}
		// Filter out invalid domains and ensure they pass active scope rules
		_ = utils.FilterFileLines(c.F.ConsolidatedSubs, func(line string) bool {
			line = strings.ToLower(strings.TrimSpace(line))
			if utils.ValidateDomain(line) != nil {
				return false
			}
			return c.hostInScope(line)
		})
		c.filterSubsToScope(c.F.ConsolidatedSubs)
		afterMerge, _ := utils.CountFileLines(c.F.ConsolidatedSubs)
		newCount = afterMerge - beforeMerge
		if newCount < 0 {
			newCount = 0
		}
		if afterMerge > 0 {
			logger.FileDebug("consolidated subs after shuffledns merge: %d", afterMerge)
		}
	}

	if c.ScanID > 0 && utils.FileExists(c.F.ShufflednsOut) {
		count, _ := ingest.ParseSubdomainsFile(c.ScanID, c.F.ShufflednsOut, "shuffledns")
		label := ""
		if shufflednsSkipped {
			label = " (partial)"
		}
		logger.Result(count, "subdomains via DNS brute-force (%d new)%s", newCount, label)
		logger.FileDebug("shuffledns output: %d subdomains -> %s", count, c.F.ShufflednsOut)
	}

	c.markStepCompleteIfNoFailure("dns_bruteforce")
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

// ─────────────────────────────────────────────────────────────
// Step 9 — Live Web Server Probing (Httpx)
// ─────────────────────────────────────────────────────────────

// stepHTTPProbing probes resolved subdomains (plus Naabu open ports) with Httpx,
// falling back to all consolidated subdomains if DNS resolution produced none.
func stepHTTPProbing(c *Ctx) flowkit.StepResult {
	if skipped, cancelled := c.resumeOrSkip("http_probing", "Step 9: HTTP Probing & Liveness Check"); skipped {
		return flowkit.StepResult{Cancelled: cancelled}
	}
	writeEmptyFile(c.F.HttpxOut)
	writeEmptyFile(c.F.HttpxLiveHosts)

	if err := prepareHttpxInput(c); err != nil {
		c.markStepFailedSafe("http_probing", err)
		logger.Error("Failed to prepare Httpx input: %v", err)
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	logger.ToolStart("httpx")
	hostInputCount, _ := utils.CountFileLines(c.F.HttpxInput)
	logger.FileDebug("httpx input: %s (%d hosts) out=%s", c.F.HttpxInput, hostInputCount, c.F.HttpxOut)

	var httpxSkipped bool
	if err := runWithSkip(c, "httpx", func(sCtx context.Context) error {
		return c.Tb.RunHttpx(sCtx, c.F.HttpxInput, c.F.HttpxOut)
	}); err != nil {
		if err == ErrToolSkipped {
			httpxSkipped = true
		} else {
			c.markStepFailedSafe("http_probing", err)
			logger.ToolFail("httpx", err.Error())
		}
	}

	if utils.FileExists(c.F.HttpxOut) {
		collectLiveHostTargetsFromHttpx(c, c.F.HttpxOut, c.F.HttpxLiveHosts)
		c.refreshPassiveWAFMap()
	}

	if c.ScanID > 0 && utils.FileExists(c.F.HttpxOut) {
		scopedHttpx, cleanupHttpx, fErr := c.filterHttpxFileToScope(c.F.HttpxOut)
		if fErr != nil {
			scopedHttpx = c.F.HttpxOut
			cleanupHttpx = func() {}
		}
		count, _ := ingest.ParseHttpxOutput(c.ScanID, scopedHttpx)
		cleanupHttpx()
		label := ""
		if httpxSkipped {
			label = " (partial)"
		}
		logger.Result(count, "live web servers confirmed%s", label)
		logger.FileDebug("httpx output: %d live hosts -> %s", count, c.F.HttpxOut)
	}

	c.markStepCompleteIfNoFailure("http_probing")
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

// ─────────────────────────────────────────────────────────────
// Step 10 — TLS Certificate Analysis (tlsx) + host metadata
// ─────────────────────────────────────────────────────────────

// stepTLSAnalysis examines TLS certificates and enriches host metadata.
// Returns true if the scan should be cancelled.
func stepTLSAnalysis(c *Ctx) flowkit.StepResult {
	if skipped, cancelled := c.resumeOrSkip("tls_analysis", "Step 10: TLS Certificate Analysis (tlsx)"); skipped {
		return flowkit.StepResult{Cancelled: cancelled}
	}

	if c.SkipTlsx {
		logger.Skip("Skipping tlsx (--skip-tlsx)")
	} else {
		runTLSAnalysisTool(c)
	}

	if c.cancelled() {
		return flowkit.StepResult{Cancelled: true}
	}

	// Host metadata enrichment (always attempted after step 9)
	enrichHostMetadata(c)
	c.refreshPassiveWAFMap()
	if len(c.WAFHosts) > 0 {
		logger.Info("Early passive WAF/CDN detection: %d protected hosts flagged for rate-safe fuzzing", len(c.WAFHosts))
	}

	c.markStepCompleteIfNoFailure("tls_analysis")
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

// runTLSAnalysisTool executes tlsx, parses its output, and re-probes any new
// subdomains discovered via certificate SANs.
func runTLSAnalysisTool(c *Ctx) {
	writeEmptyFile(c.F.TlsxOut)
	logger.ToolStart("tlsx")
	inputCount, _ := utils.CountFileLines(c.F.ConsolidatedSubs)
	logger.FileDebug("tlsx input: %s (%d hosts) out=%s", c.F.ConsolidatedSubs, inputCount, c.F.TlsxOut)

	var tlsxSkipped bool
	if err := runWithSkip(c, "tlsx", func(sCtx context.Context) error {
		return c.Tb.RunTlsx(sCtx, c.F.ConsolidatedSubs, c.F.TlsxOut)
	}); err != nil {
		if err == ErrToolSkipped {
			tlsxSkipped = true
		} else {
			c.markStepFailedSafe("tls_analysis", err)
			logger.ToolFail("tlsx", err.Error())
		}
	}

	if c.ScanID > 0 && utils.FileExists(c.F.TlsxOut) {
		newSubs, certVulns, _ := ingest.ParseTlsxOutput(c.ScanID, c.F.TlsxOut, c.Domain)
		label := ""
		if tlsxSkipped {
			label = " (partial)"
		}
		logger.Result(newSubs, "new subdomains from certificate SANs%s", label)
		if newSubs > 0 {
			// Re-merge SANs back to ConsolidatedSubs and re-probe
			newSANs := extractNewTlsxSANs(c)
			if len(newSANs) > 0 {
				reprobeSANSubdomains(c, newSANs)
			}
		}
		logger.Result(certVulns, "certificate issues (expired/self-signed/mismatch)%s", label)
	}

	// Re-sync the DB against the consolidated file: TLS-SAN subdomains were
	// ingested above filtered only by domain suffix, so any in-domain but
	// user-out-of-scope SANs must be purged now (the Step-6 purge predates
	// this discovery source).
	syncDBSubdomainsToConsolidated(c)
}

// extractNewTlsxSANs reads tlsx output and returns unique, in-scope SANs that
// are not already part of ConsolidatedSubs.
func extractNewTlsxSANs(c *Ctx) []string {
	// 1. Read existing ConsolidatedSubs
	existingSubs := make(map[string]bool)
	if fExisting, err := os.Open(c.F.ConsolidatedSubs); err == nil {
		scanner := utils.NewLargeScanner(fExisting)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line != "" {
				existingSubs[strings.ToLower(line)] = true
			}
		}
		fExisting.Close()
	}

	// 2. Read tlsx output and find unique new SANs
	var newSANs []string
	if f, err := os.Open(c.F.TlsxOut); err == nil {
		defer f.Close()
		type tlsxJSON struct {
			SANs      []string `json:"san"`
			SubjectAN []string `json:"subject_an"`
		}
		scanner := utils.NewLargeScanner(f)
		seen := make(map[string]bool)
		for scanner.Scan() {
			var res tlsxJSON
			if err := json.Unmarshal(scanner.Bytes(), &res); err == nil {
				sans := res.SANs
				if len(sans) == 0 {
					sans = res.SubjectAN
				}
				for _, san := range sans {
					san = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(san, "*.")))
					if san == "" || seen[san] {
						continue
					}
					seen[san] = true
					if utils.ValidateDomain(san) == nil && !existingSubs[san] {
						if c.hostInScope(san) {
							newSANs = append(newSANs, san)
						}
					}
				}
			}
		}
	}
	return newSANs
}

// reprobeSANSubdomains runs httpx on new SAN-discovered subdomains and merges
// the results back into the consolidated outputs.
func reprobeSANSubdomains(c *Ctx, newSANs []string) {
	reprobeSubdomainsWithHttpx(c, newSANs, c.F.TlsSanNewSubs, c.F.TlsSanHttpxOut, c.F.TlsSanHttpxLive, "SAN")
}

// reprobeSubdomainsWithHttpx runs httpx on newly discovered subdomains (from TLS
// SANs or JS bundles), ingests live URLs into the DB, merges live hosts back into
// HttpxLiveHosts, appends HttpxOut, and updates ConsolidatedSubs.
func reprobeSubdomainsWithHttpx(c *Ctx, newSubs []string, inputPath, httpxOutPath, httpxLivePath, label string) {
	if c == nil || len(newSubs) == 0 || c.Tb == nil || c.cancelled() {
		return
	}
	logger.SubStep("Re-probing %d new %s-discovered subdomains...", len(newSubs), label)
	writeEmptyFile(inputPath)
	writeEmptyFile(httpxOutPath)
	writeEmptyFile(httpxLivePath)

	if err := utils.WriteLines(inputPath, newSubs); err != nil {
		return
	}

	reprobeSkipped := false
	if err := runWithSkip(c, "httpx ("+label+" re-probe)", func(sCtx context.Context) error {
		return c.Tb.RunHttpx(sCtx, inputPath, httpxOutPath)
	}); err == ErrToolSkipped {
		reprobeSkipped = true
	}

	if utils.FileExists(httpxOutPath) {
		if c.ScanID > 0 {
			scopedOut, cleanupScoped, fErr := c.filterHttpxFileToScope(httpxOutPath)
			if fErr != nil {
				scopedOut = httpxOutPath
				cleanupScoped = func() {}
			}
			if _, err := ingest.ParseHttpxOutput(c.ScanID, scopedOut); err != nil {
				logger.Warning("Failed to parse %s httpx output: %v", label, err)
			}
			cleanupScoped()
		}

		liveCount := collectLiveHostTargetsFromHttpx(c, httpxOutPath, httpxLivePath)
		if liveCount > 0 {
			skipLabel := ""
			if reprobeSkipped {
				skipLabel = " (partial)"
			}
			logger.Result(liveCount, "live hosts from %s subdomains%s", label, skipLabel)
			_ = utils.MergeAndDeduplicate([]string{c.F.HttpxLiveHosts, httpxLivePath}, c.F.HttpxLiveHosts)
			dedupeHostURLsFile(c.F.HttpxLiveHosts)
		}

		if fIn, err := os.Open(httpxOutPath); err == nil {
			fOut, openErr := os.OpenFile(c.F.HttpxOut, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
			if openErr == nil {
				_, _ = io.Copy(fOut, fIn)
				fOut.Close()
			}
			fIn.Close()
		}
		c.refreshPassiveWAFMap()
	}

	if c.F.ConsolidatedSubs != "" {
		_ = utils.MergeAndDeduplicate([]string{c.F.ConsolidatedSubs, inputPath}, c.F.ConsolidatedSubs)
	}
}

// enrichHostMetadata marks all live hosts in the DB and collects lightweight
// metadata for ROI scoring.
func enrichHostMetadata(c *Ctx) {
	if c.ScanID <= 0 || !utils.FileExists(c.F.HttpxOut) {
		return
	}
	hostTargetCount := collectLiveHostTargetsFromHttpx(c, c.F.HttpxOut, c.F.HttpxLiveHosts)
	if hostTargetCount <= 0 {
		return
	}
	// Mark ALL live hosts in DB (uncapped) — accuracy
	allLive, _ := utils.ReadNonEmptyLines(c.F.HttpxLiveHosts)
	liveHosts := make([]string, 0, len(allLive))
	for _, h := range allLive {
		if parsed, err := neturl.Parse(h); err == nil && parsed.Hostname() != "" {
			liveHosts = append(liveHosts, strings.ToLower(parsed.Hostname()))
		}
	}
	if err := database.UpdateSubdomainsLiveBulk(c.ScanID, liveHosts); err != nil {
		logger.FileDebug("UpdateSubdomainsLiveBulk failed: %v", err)
	}

	logger.SubStep("Collecting lightweight host metadata for ROI scoring...")
	hostTargets := rankLiveHosts(c.ScanID, allLive)
	if len(hostTargets) > metadataHostCap {
		hostTargets = hostTargets[:metadataHostCap]
	}
	if count, err := metadata.CollectHostMetadataScoped(c.GoCtx, c.ScanID, hostTargets, c.Proxy, c.hostInScope); err != nil {
		logger.Warning("Host metadata enrichment failed: %v", err)
	} else if count > 0 {
		logger.Result(count, "live hosts enriched with metadata")
	}
}

// rankLiveHosts orders live host URLs by DB-derived ROI signals so the
// metadata cap keeps the most interesting hosts instead of the first N in
// file order: JS-secret flags, login surface, open-port breadth, and
// parameterized URL count. Ties preserve input order.
//
// Note: at Step-10 timing the JS-secret/login/URL signals are mostly
// unpopulated (those phases run later), so ranking here effectively leans
// on port breadth; URL-side ranking happens again after Step 16 via
// collectROIMetadataTargetsFromFile. The same ranking is reused by the
// ffuf step (Phase 3), where more signals are available.
func rankLiveHosts(scanID int64, hosts []string) []string {
	score := make(map[string]int)
	if metas, err := database.GetHostMetadata(scanID); err == nil {
		for _, m := range metas {
			h := strings.ToLower(m.Host)
			if m.HasJSSecrets {
				score[h] += 20
			}
			if m.LoginSurface {
				score[h] += 5
			}
		}
	}
	if ports, err := database.GetPorts(scanID); err == nil {
		for _, p := range ports {
			score[strings.ToLower(p.Host)] += 2
		}
	}
	if urls, err := database.GetURLs(scanID); err == nil {
		for _, u := range urls {
			if strings.Contains(u.URL, "?") && strings.Contains(u.URL, "=") {
				score[strings.ToLower(u.Host)]++
			}
		}
	}

	type rankedHost struct {
		url   string
		score int
	}
	ranked := make([]rankedHost, len(hosts))
	for i, h := range hosts {
		host := ""
		if parsed, err := neturl.Parse(h); err == nil {
			host = strings.ToLower(parsed.Hostname())
		}
		ranked[i] = rankedHost{url: h, score: score[host]}
	}
	slices.SortStableFunc(ranked, func(a, b rankedHost) int {
		return cmp.Compare(b.score, a.score)
	})
	out := make([]string, len(ranked))
	for i, r := range ranked {
		out[i] = r.url
	}
	return out
}

// ─────────────────────────────────────────────────────────────
// Step 8 — Port Scanning (Naabu)
// ─────────────────────────────────────────────────────────────

// stepPortScanning runs Naabu against DNS-resolved hosts/unique IPs (falling
// back to all consolidated subdomains if DNS resolution produced none).
func stepPortScanning(c *Ctx) flowkit.StepResult {
	if skipped, cancelled := c.resumeOrSkip("port_scanning", "Step 8: Port Scanning"); skipped {
		return flowkit.StepResult{Cancelled: cancelled}
	}

	writeEmptyFile(c.F.NaabuOut)

	if c.SkipNaabu {
		logger.Skip("Skipping Naabu (--skip-naabu)")
		c.markStepCompleteIfNoFailure("port_scanning")
	} else {
		logger.ToolStart("Naabu")
		naabuInput, ipToHosts, inputCount := prepareNaabuInput(c)
		logger.FileDebug("naabu input: %s (%d targets) out=%s", naabuInput, inputCount, c.F.NaabuOut)

		var naabuSkipped bool
		if err := runWithSkip(c, "naabu", func(sCtx context.Context) error {
			return c.Tb.RunNaabuList(sCtx, naabuInput, c.F.NaabuOut)
		}); err != nil {
			if err == ErrToolSkipped {
				naabuSkipped = true
			} else {
				c.markStepFailedSafe("port_scanning", err)
				logger.Error("Naabu failed: %v", err)
			}
		}
		if utils.FileExists(c.F.NaabuOut) {
			expandNaabuIPsToHosts(c.F.NaabuOut, ipToHosts)
			c.filterNaabuFileInPlace(c.F.NaabuOut)
		}
		// Parse and log results regardless of skip/success — partial output may exist
		if c.ScanID > 0 && utils.FileExists(c.F.NaabuOut) {
			count, _ := ingest.ParseNaabuOutput(c.ScanID, c.F.NaabuOut)
			label := ""
			if naabuSkipped {
				label = " (partial)"
			}
			logger.Result(count, "open ports%s", label)
		}

		c.markStepCompleteIfNoFailure("port_scanning")
	}
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

const maxNaabuHostsPerIP = 50

// collectResolvedDNSxRecords reads dnsx_resolved.json and returns in-scope
// resolved hostnames plus a map of allowed IP -> hostnames sharing that IP.
func collectResolvedDNSxRecords(c *Ctx) ([]string, map[string][]string) {
	if c == nil || !utils.FileExists(c.F.DnsxOut) {
		return nil, nil
	}
	f, err := os.Open(c.F.DnsxOut)
	if err != nil {
		return nil, nil
	}
	defer f.Close()

	type dnsxRec struct {
		Host string   `json:"host"`
		A    []string `json:"a"`
		AAAA []string `json:"aaaa"`
	}

	var hosts []string
	seenHost := make(map[string]bool)
	ipToHosts := make(map[string][]string)
	ipHostSeen := make(map[string]map[string]bool)

	scanner := utils.NewLargeScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec dnsxRec
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Host), "."))
		if host == "" || !c.hostInScope(host) {
			continue
		}

		allIPs := append(append([]string(nil), rec.A...), rec.AAAA...)
		hasAllowedIP := false
		for _, rawIP := range allIPs {
			ip := strings.TrimSpace(rawIP)
			if net.ParseIP(ip) == nil || !c.ipAllowed(ip) {
				continue
			}
			hasAllowedIP = true
			if ipHostSeen[ip] == nil {
				ipHostSeen[ip] = make(map[string]bool)
			}
			if !ipHostSeen[ip][host] && len(ipToHosts[ip]) < maxNaabuHostsPerIP {
				ipHostSeen[ip][host] = true
				ipToHosts[ip] = append(ipToHosts[ip], host)
			}
		}
		if len(allIPs) > 0 && !hasAllowedIP {
			continue
		}
		if !seenHost[host] {
			seenHost[host] = true
			hosts = append(hosts, host)
		}
	}
	return hosts, ipToHosts
}

func collectResolvedSubdomains(c *Ctx) ([]string, map[string][]string) {
	resolvedHosts, ipToHosts := collectResolvedDNSxRecords(c)
	seen := make(map[string]bool, len(resolvedHosts))
	for _, h := range resolvedHosts {
		seen[h] = true
	}

	if c != nil && utils.FileExists(c.F.ShufflednsOut) {
		if lines, err := utils.ReadNonEmptyLines(c.F.ShufflednsOut); err == nil {
			for _, line := range lines {
				h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(line), "."))
				if h != "" && !seen[h] && c.hostInScope(h) {
					seen[h] = true
					resolvedHosts = append(resolvedHosts, h)
				}
			}
		}
	}
	return resolvedHosts, ipToHosts
}

// prepareNaabuInput deduplicates resolved hosts by IP so naabu scans each unique
// IP once, while retaining unmapped hosts (e.g. shuffledns additions). Falls back
// to ConsolidatedSubs if DNS resolution yielded nothing.
func prepareNaabuInput(c *Ctx) (string, map[string][]string, int) {
	resolvedHosts, ipToHosts := collectResolvedSubdomains(c)
	if len(resolvedHosts) == 0 || c.F.NaabuInput == "" {
		cnt, _ := utils.CountFileLines(c.F.ConsolidatedSubs)
		return c.F.ConsolidatedSubs, nil, cnt
	}

	mappedHosts := make(map[string]bool)
	targets := make([]string, 0, len(ipToHosts)+len(resolvedHosts))
	for ip, hosts := range ipToHosts {
		targets = append(targets, ip)
		for _, h := range hosts {
			mappedHosts[h] = true
		}
	}
	for _, h := range resolvedHosts {
		if !mappedHosts[h] {
			targets = append(targets, h)
		}
	}
	slices.Sort(targets)

	if err := utils.WriteLines(c.F.NaabuInput, targets); err != nil {
		cnt, _ := utils.CountFileLines(c.F.ConsolidatedSubs)
		return c.F.ConsolidatedSubs, nil, cnt
	}
	return c.F.NaabuInput, ipToHosts, len(targets)
}

// expandNaabuIPsToHosts maps IP:port lines emitted by Naabu back to all in-scope
// virtual hostnames that share that IP so downstream HTTP probing preserves SNI/Host headers.
func expandNaabuIPsToHosts(naabuOutPath string, ipToHosts map[string][]string) {
	if len(ipToHosts) == 0 || !utils.FileExists(naabuOutPath) {
		return
	}
	lines, err := utils.ReadNonEmptyLines(naabuOutPath)
	if err != nil || len(lines) == 0 {
		return
	}

	var expanded []string
	seen := make(map[string]bool, len(lines))
	addLine := func(l string) {
		if l != "" && !seen[l] {
			seen[l] = true
			expanded = append(expanded, l)
		}
	}

	for _, line := range lines {
		h, pStr, splitErr := net.SplitHostPort(line)
		if splitErr == nil {
			if hosts, ok := ipToHosts[strings.Trim(h, "[]")]; ok && len(hosts) > 0 {
				for _, host := range hosts {
					addLine(net.JoinHostPort(host, pStr))
				}
				continue
			}
		}
		addLine(line)
	}
	_ = utils.WriteLines(naabuOutPath, expanded)
}

func prepareHttpxInput(c *Ctx) error {
	resolvedHosts, _ := collectResolvedSubdomains(c)
	var sources []string
	tmpResolved := ""
	if len(resolvedHosts) > 0 {
		tmp, err := os.CreateTemp(filepath.Dir(c.F.HttpxInput), "httpx_resolved_*.txt")
		if err == nil {
			tmpResolved = tmp.Name()
			_ = tmp.Close()
			if wErr := utils.WriteLines(tmpResolved, resolvedHosts); wErr == nil {
				sources = append(sources, tmpResolved)
			} else {
				_ = os.Remove(tmpResolved)
				tmpResolved = ""
			}
		}
	}
	if tmpResolved != "" {
		defer os.Remove(tmpResolved)
	}
	if len(sources) == 0 {
		sources = append(sources, c.F.ConsolidatedSubs)
	}
	if utils.FileExists(c.F.NaabuOut) {
		sources = append(sources, c.F.NaabuOut)
	}
	return utils.MergeAndDeduplicate(sources, c.F.HttpxInput)
}

var passiveWAFSignatures = []struct {
	marker string
	label  string
}{
	{"cloudflare", "Cloudflare"},
	{"cf-ray", "Cloudflare"},
	{"__cf_bm", "Cloudflare"},
	{"akamaighost", "Akamai"},
	{"akamai", "Akamai"},
	{"x-akamai-", "Akamai"},
	{"imperva", "Imperva"},
	{"incapsula", "Imperva"},
	{"x-iinfo", "Imperva"},
	{"visid_incap", "Imperva"},
	{"aws waf", "AWS WAF"},
	{"awswaf", "AWS WAF"},
	{"x-amzn-waf", "AWS WAF"},
	{"cloudfront", "CloudFront"},
	{"x-amz-cf-id", "CloudFront"},
	{"sucuri", "Sucuri"},
	{"x-sucuri-id", "Sucuri"},
	{"big-ip", "F5 BIG-IP"},
	{"bigip", "F5 BIG-IP"},
	{"datadome", "DataDome"},
	{"x-datadome", "DataDome"},
	{"wordfence", "Wordfence"},
	{"modsecurity", "ModSecurity"},
	{"mod_security", "ModSecurity"},
	{"fastly", "Fastly"},
	{"barracuda", "Barracuda"},
}

func detectWAFLabel(text string) string {
	lower := strings.ToLower(text)
	for _, sig := range passiveWAFSignatures {
		if strings.Contains(lower, sig.marker) {
			return sig.label
		}
	}
	return ""
}

// refreshPassiveWAFMap inspects httpx tech/web-server outputs and collected
// host_metadata headers to record WAF/CDN-fronted hosts in c.WAFHosts without
// sending noisy active WAF payloads.
func (c *Ctx) refreshPassiveWAFMap() {
	if c == nil {
		return
	}
	if c.WAFHosts == nil {
		c.WAFHosts = make(map[string]string)
	}
	if utils.FileExists(c.F.HttpxOut) {
		if f, err := os.Open(c.F.HttpxOut); err == nil {
			type httpxWAFProbe struct {
				URL       string   `json:"url"`
				Tech      []string `json:"tech"`
				WebServer string   `json:"webserver"`
			}
			scanner := utils.NewLargeScanner(f)
			for scanner.Scan() {
				var rec httpxWAFProbe
				if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
					continue
				}
				host := hostFromRawURL(rec.URL)
				if host == "" {
					continue
				}
				if label := detectWAFLabel(strings.Join(rec.Tech, " ") + " " + rec.WebServer); label != "" {
					c.WAFHosts[host] = label
				}
			}
			_ = f.Close()
		}
	}
	if c.ScanID > 0 {
		if metas, err := database.GetHostMetadata(c.ScanID); err == nil {
			for _, m := range metas {
				host := strings.ToLower(strings.TrimSpace(m.Host))
				if host == "" || m.HeadersJSON == "" {
					continue
				}
				if label := detectWAFLabel(m.HeadersJSON); label != "" {
					c.WAFHosts[host] = label
				}
			}
		}
	}
}

func (c *Ctx) filterSubsToScope(filePath string) {
	if (c.ScopeFilter == nil && c.Domain == "") || !utils.FileExists(filePath) {
		return
	}
	subCount, _ := utils.CountFileLines(filePath)
	if err := utils.FilterFileLines(filePath, func(line string) bool {
		return c.hostInScope(strings.TrimSpace(line))
	}); err == nil {
		afterCount, _ := utils.CountFileLines(filePath)
		if filtered := subCount - afterCount; filtered > 0 {
			logger.Info("Scope filter: removed %d out-of-scope subdomains", filtered)
			logger.FileDebug("scope filter (%s): %d -> %d subdomains", filePath, subCount, afterCount)
		}
	}
}

// syncDBSubdomainsToConsolidated purges DB subdomains that are absent from
// the scope-filtered consolidated file. Runs after Step 6 and is re-run
// after every later subdomain-producing step (TLS-SAN, JS extraction) so
// late discoveries can never leave out-of-scope rows in the database.
func syncDBSubdomainsToConsolidated(c *Ctx) {
	if c.ScanID <= 0 {
		return
	}
	if purged, err := ingest.SyncSubdomainsWithConsolidated(c.ScanID, c.F.ConsolidatedSubs); err == nil && purged > 0 {
		logger.FileDebug("purged %d out-of-scope subdomains from database", purged)
	}
}

// purgeExcludedDNSxIPs removes hosts from DnsxOut and ConsolidatedSubs when
// all of their resolved A/AAAA IPs fall inside Scope.ExcludeIPs.
func (c *Ctx) purgeExcludedDNSxIPs() {
	if c == nil || c.ScopeFilter == nil || !utils.FileExists(c.F.DnsxOut) {
		return
	}
	type dnsxIPRec struct {
		Host string   `json:"host"`
		A    []string `json:"a"`
		AAAA []string `json:"aaaa"`
	}
	excludedHosts := make(map[string]bool)
	allowedHosts := make(map[string]bool)

	_ = utils.FilterFileLines(c.F.DnsxOut, func(line string) bool {
		var rec dnsxIPRec
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &rec); err != nil || rec.Host == "" {
			return false
		}
		allIPs := append(append([]string(nil), rec.A...), rec.AAAA...)
		if len(allIPs) == 0 {
			return true
		}
		hasAllowed := false
		for _, ip := range allIPs {
			if c.ipAllowed(ip) {
				hasAllowed = true
				break
			}
		}
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Host), "."))
		if !hasAllowed {
			excludedHosts[h] = true
			return false
		}
		allowedHosts[h] = true
		return true
	})

	// Drop only hosts with zero allowed records across all DNSx lines.
	for h := range allowedHosts {
		delete(excludedHosts, h)
	}
	if len(excludedHosts) > 0 && utils.FileExists(c.F.ConsolidatedSubs) {
		_ = utils.FilterFileLines(c.F.ConsolidatedSubs, func(line string) bool {
			h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(line), "."))
			return !excludedHosts[h]
		})
		syncDBSubdomainsToConsolidated(c)
	}
}
