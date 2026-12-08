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
	"net"
	neturl "net/url"
	"os"
	"path/filepath"
	"regexp"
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
	writeEmptyFile(c.F.DnsxPermOut)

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
	seedApexDomainInConsolidated(c)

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

	runInitialDNSxPass(c, subCount)

	c.markStepCompleteIfNoFailure("dns_resolution")
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

func runInitialDNSxPass(c *Ctx, subCount int) {
	logger.ToolStart("dnsx")
	logger.FileDebug("dnsx input: %s (%d lines) out=%s", c.F.ConsolidatedSubs, subCount, c.F.DnsxOut)

	var dnsxSkipped bool
	dnsxErr := runWithSkip(c, "dnsx", func(sCtx context.Context) error {
		return c.Tb.RunDnsx(sCtx, c.F.ConsolidatedSubs, c.F.DnsxOut, c.ResolversPath)
	})
	if dnsxErr != nil {
		if dnsxErr == ErrToolSkipped {
			dnsxSkipped = true
		} else if !c.cancelled() {
			c.markStepFailedSafe("dns_resolution", dnsxErr)
			logger.ToolFail("dnsx", dnsxErr.Error())
		}
	}

	if utils.FileExists(c.F.DnsxOut) {
		c.purgeExcludedDNSxIPs()
		processDnsxPostDiscovery(c)
		if !dnsxSkipped && dnsxErr == nil && !c.cancelled() {
			runDNSPermutations(c)
		}
		uniqueHosts, _ := utils.CountUniqueDNSxHosts(c.F.DnsxOut)
		resolvedCount, _ := utils.CountFileLines(c.F.DnsxOut)
		label := ""
		if dnsxSkipped {
			label = " (partial)"
		}
		logger.Result(uniqueHosts, "hosts resolved (%d DNS records)%s", resolvedCount, label)
		logger.FileDebug("dnsx output: %d hosts (%d resolved records) -> %s", uniqueHosts, resolvedCount, c.F.DnsxOut)
	}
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

	writeEmptyFile(c.F.ShufflednsOut)
	writeEmptyFile(c.F.ShufflednsDnsxOut)

	if c.SkipShuffleDNS {
		logger.Skip("Skipping ShuffleDNS (--skip-shuffledns)")
		logger.FileDebug("shuffledns skipped via --skip-shuffledns flag")
		c.markStepCompleteIfNoFailure("dns_bruteforce")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	if !validateDNSBruteforceInputs(c) {
		c.markStepCompleteIfNoFailure("dns_bruteforce")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	logger.ToolStart("ShuffleDNS")
	logger.FileDebug("shuffledns input: domain=%s wordlist=%s resolvers=%s out=%s",
		c.Domain, c.DNSWordlistPath, c.ResolversPath, c.F.ShufflednsOut)

	var shufflednsSkipped bool
	err := runWithSkip(c, "shuffledns", func(sCtx context.Context) error {
		return c.Tb.RunShuffleDNS(sCtx, c.Domain, c.DNSWordlistPath, c.ResolversPath, c.F.ShufflednsOut)
	})
	if err != nil {
		if err == ErrToolSkipped {
			shufflednsSkipped = true
		} else if !c.cancelled() {
			c.markStepFailedSafe("dns_bruteforce", err)
			logger.ToolFail("ShuffleDNS", err.Error())
		}
	}

	newCount := 0
	if err == nil && !shufflednsSkipped && !c.cancelled() {
		runSubzoneBruteforce(c)
	}
	if (err == nil || shufflednsSkipped) && !c.cancelled() {
		if utils.FileExists(c.F.ShufflednsOut) {
			newCount = mergeBruteforcedIntoConsolidated(c)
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
	}

	c.markStepCompleteIfNoFailure("dns_bruteforce")
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

func validateDNSBruteforceInputs(c *Ctx) bool {
	if c.DNSWordlistPath == "" {
		if autoWl := config.ResolveSecListFile("Discovery/DNS/subdomains-top1million-5000.txt"); autoWl != "" {
			c.DNSWordlistPath = autoWl
			logger.Info("Auto-detected SecLists DNS wordlist for ShuffleDNS: %s", autoWl)
		} else {
			logger.Skip("Skipping DNS Brute-Force (no wordlist — run 'argus setup')")
			logger.Info("Use --dns-wordlist or run 'argus setup' to install SecLists")
			logger.FileDebug("shuffledns skipped: no --dns-wordlist provided and SecLists not found on device")
			return false
		}
	}
	if !utils.FileExists(c.DNSWordlistPath) {
		logger.Warning("DNS wordlist not found: %s", c.DNSWordlistPath)
		logger.Info("Install seclists (apt install seclists / pacman -S seclists) or provide a valid --dns-wordlist path")
		logger.FileDebug("shuffledns skipped: wordlist does not exist at %s", c.DNSWordlistPath)
		return false
	}
	if c.ResolversPath != "" && !utils.FileExists(c.ResolversPath) {
		logger.Warning("Resolvers file not found: %s", c.ResolversPath)
		logger.Info("Provide a valid --resolvers file path")
		logger.FileDebug("shuffledns skipped: resolvers file does not exist at %s", c.ResolversPath)
		return false
	}
	return true
}

func mergeBruteforcedIntoConsolidated(c *Ctx) int {
	c.filterSubsToScope(c.F.ShufflednsOut)
	beforeMerge, _ := utils.CountFileLines(c.F.ConsolidatedSubs)
	if err := utils.MergeAndDeduplicate(
		[]string{c.F.ConsolidatedSubs, c.F.ShufflednsOut},
		c.F.ConsolidatedSubs,
	); err != nil {
		logger.Warning("Failed to merge brute-force results: %v", err)
	}
	_ = utils.FilterFileLines(c.F.ConsolidatedSubs, func(line string) bool {
		line = strings.ToLower(strings.TrimSpace(line))
		return utils.ValidateDomain(line) == nil && c.hostInScope(line)
	})
	c.filterSubsToScope(c.F.ConsolidatedSubs)
	afterMerge, _ := utils.CountFileLines(c.F.ConsolidatedSubs)
	newCount := max(0, afterMerge-beforeMerge)
	if afterMerge > 0 {
		logger.FileDebug("consolidated subs after shuffledns merge: %d", afterMerge)
	}
	if !c.cancelled() {
		resolveBruteforcedSubdomains(c)
	}
	return newCount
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
	writeEmptyFile(c.F.HttpxLiveOrigins)

	if err := prepareHttpxInput(c); err != nil {
		c.markStepFailedSafe("http_probing", err)
		logger.Error("Failed to prepare Httpx input: %v", err)
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	hostInputCount, _ := utils.CountFileLines(c.F.HttpxInput)
	logger.FileDebug("httpx input: %s (%d hosts) out=%s", c.F.HttpxInput, hostInputCount, c.F.HttpxOut)
	if hostInputCount == 0 {
		logger.ToolSkip("httpx", "no targets")
		c.markStepCompleteIfNoFailure("http_probing")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	logger.ToolStart("httpx")
	var httpxSkipped bool
	if err := runWithSkip(c, "httpx", func(sCtx context.Context) error {
		return c.Tb.RunHttpx(sCtx, c.F.HttpxInput, c.F.HttpxOut)
	}); err != nil {
		if err == ErrToolSkipped {
			httpxSkipped = true
		} else if !c.cancelled() {
			c.markStepFailedSafe("http_probing", err)
			logger.ToolFail("httpx", err.Error())
		}
	}

	if utils.FileExists(c.F.HttpxOut) {
		collectLiveHostTargetsFromHttpx(c, c.F.HttpxOut, c.F.HttpxLiveHosts)
		c.refreshPassiveWAFMap()
		harvestHttpxFQDNsAndHeaders(c)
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

	writeEmptyFile(c.F.TlsxOut)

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
	tlsxTarget := prepareTlsxInput(c)
	inputCount, _ := utils.CountFileLines(tlsxTarget)
	logger.FileDebug("tlsx input: %s (%d hosts) out=%s", tlsxTarget, inputCount, c.F.TlsxOut)
	if inputCount == 0 {
		logger.ToolSkip("tlsx", "no targets")
		return
	}
	logger.ToolStart("tlsx")

	var tlsxSkipped bool
	if err := runWithSkip(c, "tlsx", func(sCtx context.Context) error {
		return c.Tb.RunTlsx(sCtx, tlsxTarget, c.F.TlsxOut)
	}); err != nil {
		if err == ErrToolSkipped {
			tlsxSkipped = true
		} else if !c.cancelled() {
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

// extractNewTlsxSANs reads tlsx output and returns unique, in-scope SANs (and Subject CNs) that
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

	// 2. Read tlsx output and find unique new SANs / Subject CNs
	var newSANs []string
	if f, err := os.Open(c.F.TlsxOut); err == nil {
		defer f.Close()
		type tlsxJSON struct {
			SANs      []string `json:"san"`
			SubjectAN []string `json:"subject_an"`
			SubjectCN string   `json:"subject_cn"`
		}
		scanner := utils.NewLargeScanner(f)
		seen := make(map[string]bool)
		for scanner.Scan() {
			var res tlsxJSON
			if err := json.Unmarshal(scanner.Bytes(), &res); err == nil {
				sans := make([]string, 0, len(res.SANs)+len(res.SubjectAN)+1)
				sans = append(sans, res.SANs...)
				sans = append(sans, res.SubjectAN...)
				if res.SubjectCN != "" {
					sans = append(sans, res.SubjectCN)
				}
				for _, san := range sans {
					san = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(san, "*.")))
					san = strings.TrimSuffix(san, ".")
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

	// Resolve new SAN/JS/header subdomains with dnsx first so Step 17/Step 8/DB get IPs & CNAMEs.
	resolveSubdomainsSubsetToDnsx(c, inputPath, label)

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
			syncHttpxLiveOrigins(c.F.HttpxLiveHosts, c.F.HttpxLiveOrigins)
		}

		appendFileLines(httpxOutPath, c.F.HttpxOut)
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
	if count, err := metadata.CollectHostMetadataWithOptions(c.GoCtx, c.ScanID, hostTargets, c.metadataCollectorOptions()); err != nil {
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
		mergeUncoverPortsIntoNaabu(c)
		if c.ScanID > 0 && utils.FileExists(c.F.NaabuOut) {
			if count, _ := ingest.ParseNaabuOutput(c.ScanID, c.F.NaabuOut); count > 0 {
				logger.Result(count, "open ports from search-engine discoveries")
			}
		}
		c.markStepCompleteIfNoFailure("port_scanning")
	} else {
		naabuInput, ipToHosts, inputCount := prepareNaabuInput(c)
		logger.FileDebug("naabu input: %s (%d targets) out=%s", naabuInput, inputCount, c.F.NaabuOut)

		var naabuSkipped bool
		if inputCount == 0 {
			logger.ToolSkip("Naabu", "no targets")
		} else {
			logger.ToolStart("Naabu")
			if err := runWithSkip(c, "naabu", func(sCtx context.Context) error {
				return c.Tb.RunNaabuList(sCtx, naabuInput, c.F.NaabuOut)
			}); err != nil {
				if err == ErrToolSkipped {
					naabuSkipped = true
				} else if !c.cancelled() {
					c.markStepFailedSafe("port_scanning", err)
					logger.Error("Naabu failed: %v", err)
				}
			}
			if utils.FileExists(c.F.NaabuOut) {
				expandNaabuIPsToHosts(c.F.NaabuOut, ipToHosts)
			}
		}
		mergeUncoverPortsIntoNaabu(c)
		if utils.FileExists(c.F.NaabuOut) {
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
	uncoverIPs, _ := extractUncoverNaabuTargets(c.F.UncoverOut, c)
	if (len(resolvedHosts) == 0 && len(uncoverIPs) == 0) || c.F.NaabuInput == "" {
		cnt, _ := utils.CountFileLines(c.F.ConsolidatedSubs)
		return c.F.ConsolidatedSubs, nil, cnt
	}

	mappedHosts := make(map[string]bool)
	seenTarget := make(map[string]bool)
	targets := make([]string, 0, len(ipToHosts)+len(resolvedHosts)+len(uncoverIPs))
	for ip, hosts := range ipToHosts {
		if !seenTarget[ip] {
			seenTarget[ip] = true
			targets = append(targets, ip)
		}
		for _, h := range hosts {
			mappedHosts[h] = true
		}
	}
	for _, ip := range uncoverIPs {
		if !seenTarget[ip] {
			seenTarget[ip] = true
			targets = append(targets, ip)
		}
	}
	for _, h := range resolvedHosts {
		if !mappedHosts[h] && !seenTarget[h] {
			seenTarget[h] = true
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
	if c == nil {
		return
	}
	c.purgeExcludedDNSxIPsFile(c.F.DnsxOut, true)
}

func (c *Ctx) purgeExcludedDNSxIPsFile(dnsxPath string, syncConsolidated bool) {
	if c == nil || c.ScopeFilter == nil || dnsxPath == "" || !utils.FileExists(dnsxPath) {
		return
	}
	type dnsxIPRec struct {
		Host string   `json:"host"`
		A    []string `json:"a"`
		AAAA []string `json:"aaaa"`
	}
	excludedHosts := make(map[string]bool)
	allowedHosts := make(map[string]bool)

	_ = utils.FilterFileLines(dnsxPath, func(line string) bool {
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
	if syncConsolidated && len(excludedHosts) > 0 && utils.FileExists(c.F.ConsolidatedSubs) {
		_ = utils.FilterFileLines(c.F.ConsolidatedSubs, func(line string) bool {
			h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(line), "."))
			return !excludedHosts[h]
		})
		syncDBSubdomainsToConsolidated(c)
	}
}

var dnsDomainTokenRegex = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b`)

func seedApexDomainInConsolidated(c *Ctx) {
	if c == nil || c.Domain == "" || c.F.ConsolidatedSubs == "" {
		return
	}
	apex := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.Domain), "."))
	if utils.ValidateDomain(apex) != nil || !c.hostInScope(apex) {
		return
	}
	lines, _ := utils.ReadNonEmptyLines(c.F.ConsolidatedSubs)
	for _, l := range lines {
		if strings.EqualFold(strings.TrimSpace(l), apex) {
			return
		}
	}
	appendLinesToFile(c.F.ConsolidatedSubs, []string{apex})
}

func processDnsxPostDiscovery(c *Ctx) {
	if c == nil || !utils.FileExists(c.F.DnsxOut) {
		return
	}
	domainIPs, discoveredSubs := extractDnsxIPsAndEmbeddedSubs(c, c.F.DnsxOut)
	if c.ScanID > 0 && len(domainIPs) > 0 {
		if err := database.UpdateSubdomainsIPBulk(c.ScanID, domainIPs); err != nil {
			logger.FileDebug("UpdateSubdomainsIPBulk failed: %v", err)
		}
	}
	if len(discoveredSubs) == 0 {
		return
	}
	newSubs := filterNewConsolidatedSubs(c, discoveredSubs)
	if len(newSubs) == 0 {
		return
	}
	logger.Result(len(newSubs), "new subdomains extracted from DNS TXT/MX/NS/CNAME records")
	appendLinesToFile(c.F.ConsolidatedSubs, newSubs)
	if c.ScanID > 0 {
		_ = database.AddSubdomains(c.ScanID, newSubs, "dns-records")
	}
	syncDBSubdomainsToConsolidated(c)
}

func extractDnsxIPsAndEmbeddedSubs(c *Ctx, dnsxPath string) (map[string]string, []string) {
	domainIPs := make(map[string]string)
	var extra []string
	seenExtra := make(map[string]bool)

	f, err := os.Open(dnsxPath)
	if err != nil {
		return domainIPs, nil
	}
	defer f.Close()

	type dnsxFull struct {
		Host  string   `json:"host"`
		A     []string `json:"a"`
		AAAA  []string `json:"aaaa"`
		CNAME []string `json:"cname"`
		MX    []string `json:"mx"`
		NS    []string `json:"ns"`
		TXT   []string `json:"txt"`
	}
	addCandidate := func(raw string) {
		cand := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if cand == "" || seenExtra[cand] || utils.ValidateDomain(cand) != nil || !c.hostInScope(cand) {
			return
		}
		seenExtra[cand] = true
		extra = append(extra, cand)
	}

	sc := utils.NewLargeScanner(f)
	for sc.Scan() {
		var rec dnsxFull
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			continue
		}
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Host), "."))
		if h != "" && c.hostInScope(h) {
			if ip := firstAllowedDNSxIP(c, rec.A, rec.AAAA); ip != "" {
				domainIPs[h] = ip
			}
		}
		for _, v := range append(append(append([]string(nil), rec.CNAME...), rec.MX...), rec.NS...) {
			addCandidate(v)
		}
		for _, txt := range rec.TXT {
			for _, m := range dnsDomainTokenRegex.FindAllString(txt, -1) {
				addCandidate(m)
			}
		}
	}
	return domainIPs, extra
}

func firstAllowedDNSxIP(c *Ctx, ipsA, ipsAAAA []string) string {
	for _, raw := range ipsA {
		ip := strings.TrimSpace(raw)
		if ip != "" && c.ipAllowed(ip) {
			return ip
		}
	}
	for _, raw := range ipsAAAA {
		ip := strings.TrimSpace(raw)
		if ip != "" && c.ipAllowed(ip) {
			return ip
		}
	}
	return ""
}

var dnsPermModifiers = []string{
	"dev", "stg", "staging", "stage", "qa", "test", "uat", "prod",
	"internal", "admin", "api", "beta", "v1", "v2", "app", "portal",
}

func buildDNSPermutations(existing []string, domain string, limit int) []string {
	if len(existing) == 0 || domain == "" || limit <= 0 {
		return nil
	}
	known := make(map[string]bool, len(existing))
	var seedHosts []string
	for _, h := range existing {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		known[h] = true
		if h != domain {
			seedHosts = append(seedHosts, h)
		}
	}
	var out []string
	seen := make(map[string]bool)
	emit := func(cand string) bool {
		if len(out) >= limit {
			return false
		}
		if known[cand] || seen[cand] || utils.ValidateDomain(cand) != nil {
			return true
		}
		seen[cand] = true
		out = append(out, cand)
		return true
	}

	for _, h := range seedHosts {
		if !appendSubdomainPermutations(h, domain, emit) {
			return out
		}
	}
	return out
}

func appendSubdomainPermutations(h, domain string, emit func(string) bool) bool {
	suffix := "." + domain
	if !strings.HasSuffix(h, suffix) {
		return true
	}
	sub := strings.TrimSuffix(h, suffix)
	firstLabel, rest, hasDot := strings.Cut(sub, ".")
	tail := domain
	if hasDot {
		tail = rest + "." + domain
	}
	for _, mod := range dnsPermModifiers {
		if !emit(mod+"-"+firstLabel+"."+tail) || !emit(firstLabel+"-"+mod+"."+tail) || !emit(mod+"."+h) {
			return false
		}
	}
	// Numeric neighbor variations (e.g. app1 -> app2, app01 -> app02).
	if idx := strings.IndexAny(firstLabel, "0123456789"); idx > 0 {
		prefix := firstLabel[:idx]
		for _, n := range []string{"0", "1", "2", "3", "01", "02"} {
			if !emit(prefix + n + "." + tail) {
				return false
			}
		}
	}
	return true
}

func runDNSPermutations(c *Ctx) {
	if c == nil || c.Tb == nil || c.Domain == "" || c.cancelled() {
		return
	}
	resolved, _ := collectResolvedDNSxRecords(c)
	if len(resolved) == 0 {
		return
	}
	existing, _ := utils.ReadNonEmptyLines(c.F.ConsolidatedSubs)
	const maxPermCandidates = 8000
	cands := buildDNSPermutations(resolved, c.Domain, maxPermCandidates)
	if len(cands) == 0 {
		_ = existing
		return
	}
	// Filter out already known consolidated entries too.
	knownSet := make(map[string]bool, len(existing))
	for _, e := range existing {
		knownSet[strings.ToLower(strings.TrimSpace(e))] = true
	}
	var filtered []string
	for _, cand := range cands {
		if !knownSet[cand] && c.hostInScope(cand) {
			filtered = append(filtered, cand)
		}
	}
	if len(filtered) == 0 {
		return
	}

	permIn := c.F.DnsxPermOut + ".in"
	if err := utils.WriteLines(permIn, filtered); err != nil {
		return
	}
	defer removeFileIfExists(permIn)
	writeEmptyFile(c.F.DnsxPermOut)

	logger.SubStep("Resolving %d targeted DNS permutations...", len(filtered))
	_ = runWithSkip(c, "dnsx (permutations)", func(sCtx context.Context) error {
		return c.Tb.RunDnsx(sCtx, permIn, c.F.DnsxPermOut, c.ResolversPath)
	})
	if utils.FileExists(c.F.DnsxPermOut) {
		appendDnsxSubsetAndSync(c, c.F.DnsxPermOut, "dns-permutation")
	}
}

func appendDnsxSubsetAndSync(c *Ctx, subsetDnsxPath, source string) {
	if !utils.FileExists(subsetDnsxPath) {
		return
	}
	// Filter IP exclusions cleanly against subset file before merging into DnsxOut.
	c.purgeExcludedDNSxIPsFile(subsetDnsxPath, false)

	domainIPs, _ := extractDnsxIPsAndEmbeddedSubs(c, subsetDnsxPath)
	if len(domainIPs) == 0 {
		return
	}
	resolvedHosts := make([]string, 0, len(domainIPs))
	for h := range domainIPs {
		resolvedHosts = append(resolvedHosts, h)
	}
	newSubs := filterNewConsolidatedSubs(c, resolvedHosts)
	if len(newSubs) > 0 {
		logger.Result(len(newSubs), "new subdomains discovered via %s", source)
		appendLinesToFile(c.F.ConsolidatedSubs, newSubs)
		if c.ScanID > 0 {
			_ = database.AddSubdomains(c.ScanID, newSubs, source)
		}
	}
	if c.ScanID > 0 {
		_ = database.UpdateSubdomainsIPBulk(c.ScanID, domainIPs)
	}
	appendFileLines(subsetDnsxPath, c.F.DnsxOut)
	syncDBSubdomainsToConsolidated(c)
}

func runSubzoneBruteforce(c *Ctx) {
	if c == nil || c.Tb == nil || c.DNSWordlistPath == "" || c.cancelled() {
		return
	}
	lines, err := utils.ReadNonEmptyLines(c.F.ConsolidatedSubs)
	if err != nil || len(lines) == 0 {
		return
	}
	subzones := pickActiveSubzones(lines, c.Domain, 5)
	if len(subzones) == 0 {
		return
	}
	shortlist := createTopWordlistSlice(c.DNSWordlistPath, 1000)
	if shortlist == "" {
		return
	}
	defer removeFileIfExists(shortlist)

	logger.SubStep("Running targeted multi-level brute-force across %d subzones...", len(subzones))
	for _, sz := range subzones {
		if c.cancelled() {
			break
		}
		tmpOut := c.F.ShufflednsOut + "." + sz + ".tmp"
		err := runWithSkip(c, "shuffledns ("+sz+")", func(sCtx context.Context) error {
			return c.Tb.RunShuffleDNS(sCtx, sz, shortlist, c.ResolversPath, tmpOut)
		})
		if utils.FileExists(tmpOut) {
			c.filterSubsToScope(tmpOut)
			appendFileLines(tmpOut, c.F.ShufflednsOut)
			removeFileIfExists(tmpOut)
		}
		if err == ErrToolSkipped {
			break
		}
	}
}

func pickActiveSubzones(hosts []string, domain string, maxZones int) []string {
	counts := make(map[string]int)
	suffix := "." + strings.ToLower(strings.TrimSpace(domain))
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if !strings.HasSuffix(h, suffix) || h == domain || strings.HasPrefix(h, "www.") {
			continue
		}
		rel := strings.TrimSuffix(h, suffix)
		parts := strings.Split(rel, ".")
		zone := ""
		if len(parts) >= 2 {
			zone = parts[len(parts)-1] + suffix
		} else {
			zone = h
		}
		counts[zone]++
	}
	type zc struct {
		zone  string
		count int
	}
	var ranked []zc
	for z, cnt := range counts {
		if cnt >= 2 {
			ranked = append(ranked, zc{zone: z, count: cnt})
		}
	}
	slices.SortFunc(ranked, func(a, b zc) int {
		if a.count != b.count {
			return cmp.Compare(b.count, a.count)
		}
		return cmp.Compare(a.zone, b.zone)
	})
	if len(ranked) > maxZones {
		ranked = ranked[:maxZones]
	}
	out := make([]string, len(ranked))
	for i, r := range ranked {
		out[i] = r.zone
	}
	return out
}

func createTopWordlistSlice(src string, maxWords int) string {
	f, err := os.Open(src)
	if err != nil {
		return ""
	}
	defer f.Close()
	tmp, err := os.CreateTemp("", "argus-subzone-wl-*.txt")
	if err != nil {
		return ""
	}
	name := tmp.Name()
	sc := utils.NewLargeScanner(f)
	count := 0
	for sc.Scan() && count < maxWords {
		line := strings.TrimSpace(sc.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			_, _ = tmp.WriteString(line + "\n")
			count++
		}
	}
	_ = tmp.Close()
	if count == 0 {
		_ = os.Remove(name)
		return ""
	}
	return name
}

func resolveBruteforcedSubdomains(c *Ctx) {
	if c == nil || c.Tb == nil || !utils.FileExists(c.F.ShufflednsOut) {
		return
	}
	resolved, _ := collectResolvedDNSxRecords(c)
	seen := make(map[string]bool, len(resolved))
	for _, r := range resolved {
		seen[r] = true
	}
	bruteLines, _ := utils.ReadNonEmptyLines(c.F.ShufflednsOut)
	var needDnsx []string
	for _, line := range bruteLines {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(line), "."))
		if h != "" && !seen[h] && c.hostInScope(h) {
			seen[h] = true
			needDnsx = append(needDnsx, h)
		}
	}
	if len(needDnsx) == 0 {
		return
	}
	inPath := c.F.ShufflednsDnsxOut + ".in"
	if err := utils.WriteLines(inPath, needDnsx); err != nil {
		return
	}
	defer removeFileIfExists(inPath)
	writeEmptyFile(c.F.ShufflednsDnsxOut)
	logger.SubStep("Resolving %d newly brute-forced subdomains with dnsx (IPs/CNAMEs)...", len(needDnsx))
	_ = runWithSkip(c, "dnsx (bruteforce)", func(sCtx context.Context) error {
		return c.Tb.RunDnsx(sCtx, inPath, c.F.ShufflednsDnsxOut, c.ResolversPath)
	})
	if utils.FileExists(c.F.ShufflednsDnsxOut) {
		appendDnsxSubsetAndSync(c, c.F.ShufflednsDnsxOut, "shuffledns")
	}
}

func resolveSubdomainsSubsetToDnsx(c *Ctx, inputPath, label string) {
	if c == nil || c.Tb == nil || !utils.FileExists(inputPath) {
		return
	}
	tmpOut := inputPath + ".dnsx.json"
	writeEmptyFile(tmpOut)
	defer removeFileIfExists(tmpOut)
	_ = runWithSkip(c, "dnsx ("+label+")", func(sCtx context.Context) error {
		return c.Tb.RunDnsx(sCtx, inputPath, tmpOut, c.ResolversPath)
	})
	if utils.FileExists(tmpOut) {
		appendDnsxSubsetAndSync(c, tmpOut, label)
	}
}

func mergeUncoverPortsIntoNaabu(c *Ctx) {
	if c == nil || !utils.FileExists(c.F.UncoverOut) {
		return
	}
	_, hostPorts := extractUncoverNaabuTargets(c.F.UncoverOut, c)
	if len(hostPorts) == 0 {
		return
	}
	tmp := c.F.NaabuOut + ".uncover.tmp"
	if err := utils.WriteLines(tmp, hostPorts); err != nil {
		return
	}
	defer removeFileIfExists(tmp)
	_ = utils.MergeAndDeduplicate([]string{c.F.NaabuOut, tmp}, c.F.NaabuOut)
}

func harvestHttpxFQDNsAndHeaders(c *Ctx) {
	if c == nil || !utils.FileExists(c.F.HttpxOut) {
		return
	}
	f, err := os.Open(c.F.HttpxOut)
	if err != nil {
		return
	}
	defer f.Close()

	seen := make(map[string]bool)
	var discovered, extraURLs []string
	addHost := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(h, "*.")), "."))
		if h != "" && !seen[h] && utils.ValidateDomain(h) == nil && c.hostInScope(h) {
			seen[h] = true
			discovered = append(discovered, h)
		}
	}
	addURLStr := func(raw string) {
		raw = strings.TrimSpace(raw)
		if !utils.IsValidHTTPURL(raw) {
			return
		}
		if parsed, err := neturl.Parse(raw); err == nil && parsed.Hostname() != "" && c.urlInScope(parsed) {
			addHost(parsed.Hostname())
			extraURLs = append(extraURLs, raw)
		}
	}

	sc := utils.NewLargeScanner(f)
	for sc.Scan() {
		processHttpxHarvestLine(sc.Bytes(), addHost, addURLStr)
	}

	if len(extraURLs) > 0 && c.F.UncoverURLsOut != "" {
		tmp := c.F.HttpxOut + ".urls.tmp"
		if utils.WriteLines(tmp, extraURLs) == nil {
			appendFileLines(tmp, c.F.UncoverURLsOut)
			removeFileIfExists(tmp)
		}
	}

	reprobeHarvestedHeaderSubs(c, discovered)
}

func processHttpxHarvestLine(line []byte, addHost, addURLStr func(string)) {
	var rec struct {
		EFQDN    []string                `json:"efqdn"`
		Location string                  `json:"location"`
		Header   map[string]any          `json:"header"`
		Chain    []ingest.HttpxChainItem `json:"chain"`
	}
	if json.Unmarshal(line, &rec) != nil {
		return
	}
	for _, fq := range rec.EFQDN {
		addHost(fq)
	}
	addURLStr(rec.Location)
	for _, ch := range rec.Chain {
		addURLStr(ch.RequestURL)
		addURLStr(ch.Location)
	}
	for k, val := range rec.Header {
		switch strings.ToLower(k) {
		case "location", "content-security-policy", "link", "access-control-allow-origin":
			if s, ok := val.(string); ok {
				for _, m := range dnsDomainTokenRegex.FindAllString(s, -1) {
					addHost(m)
				}
			}
		}
	}
}

func reprobeHarvestedHeaderSubs(c *Ctx, discovered []string) {
	newSubs := filterNewConsolidatedSubs(c, discovered)
	if len(newSubs) == 0 {
		return
	}
	logger.Result(len(newSubs), "new subdomains extracted from HTTP headers/FQDN links")
	if c.ScanID > 0 {
		_ = database.AddSubdomains(c.ScanID, newSubs, "httpx-header")
	}
	inPath := c.F.HttpxOut + ".efqdn.subs"
	outPath := c.F.HttpxOut + ".efqdn.json"
	livePath := c.F.HttpxOut + ".efqdn.live"
	defer removeFileIfExists(inPath)
	defer removeFileIfExists(outPath)
	defer removeFileIfExists(livePath)
	reprobeSubdomainsWithHttpx(c, newSubs, inPath, outPath, livePath, "HTTP-Header/FQDN")
}

func prepareTlsxInput(c *Ctx) string {
	if c == nil || c.F.TlsxInput == "" {
		if c != nil {
			return c.F.ConsolidatedSubs
		}
		return ""
	}
	var sources []string
	if utils.FileExists(c.F.ConsolidatedSubs) {
		sources = append(sources, c.F.ConsolidatedSubs)
	}
	if tmpLive := writeTempTlsxLiveNames(c); tmpLive != "" {
		defer removeFileIfExists(tmpLive)
		sources = append(sources, tmpLive)
	}
	if tmpPorts := writeTempTlsxNaabuPorts(c); tmpPorts != "" {
		defer removeFileIfExists(tmpPorts)
		sources = append(sources, tmpPorts)
	}
	if len(sources) == 0 {
		return c.F.ConsolidatedSubs
	}
	if utils.MergeAndDeduplicate(sources, c.F.TlsxInput) != nil {
		return c.F.ConsolidatedSubs
	}
	return c.F.TlsxInput
}

func writeTempTlsxLiveNames(c *Ctx) string {
	if !utils.FileExists(c.F.HttpxLiveHosts) {
		return ""
	}
	hosts, err := utils.ReadNonEmptyLines(c.F.HttpxLiveHosts)
	if err != nil {
		return ""
	}
	var liveNames []string
	for _, uStr := range hosts {
		parsed, pErr := neturl.Parse(uStr)
		if pErr != nil || parsed.Hostname() == "" {
			continue
		}
		if port := parsed.Port(); port != "" {
			liveNames = append(liveNames, net.JoinHostPort(parsed.Hostname(), port))
		} else {
			liveNames = append(liveNames, parsed.Hostname())
		}
	}
	if len(liveNames) == 0 {
		return ""
	}
	tmpLive := c.F.TlsxInput + ".live.tmp"
	if utils.WriteLines(tmpLive, liveNames) != nil {
		return ""
	}
	return tmpLive
}

var commonTLSPorts = map[string]bool{
	"443": true, "8443": true, "4443": true, "9443": true,
	"10443": true, "465": true, "993": true, "995": true, "636": true, "990": true,
}

func writeTempTlsxNaabuPorts(c *Ctx) string {
	if !utils.FileExists(c.F.NaabuOut) {
		return ""
	}
	lines, err := utils.ReadNonEmptyLines(c.F.NaabuOut)
	if err != nil {
		return ""
	}
	var portTargets []string
	for _, l := range lines {
		if _, port, sErr := net.SplitHostPort(l); sErr == nil && commonTLSPorts[port] {
			portTargets = append(portTargets, l)
		}
	}
	if len(portTargets) == 0 {
		return ""
	}
	tmpPorts := c.F.TlsxInput + ".ports.tmp"
	if utils.WriteLines(tmpPorts, portTargets) != nil {
		return ""
	}
	return tmpPorts
}
