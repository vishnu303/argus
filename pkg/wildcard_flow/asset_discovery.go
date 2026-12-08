// Phase 1 — Asset Discovery (Steps 2–5)
//
// Collects all possible subdomains/assets before any validation.
// Wayback/GAU are intentionally excluded — they run in Phase 3
// (Content Discovery) after live hosts are known.
//
//  2. Passive Subdomain Enumeration (Subfinder + Assetfinder + Sublist3r) [Parallel]
//  3. Active Subdomain Enumeration (Amass) [Optional]
//  4. GitHub Subdomain Discovery [Requires token]
//  5. Search-Engine Dorking (Uncover) [Optional]
package wildcard_flow

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/vishnu303/argus/pkg/flowkit"
	"github.com/vishnu303/argus/pkg/ingest"
	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/tools"
	"github.com/vishnu303/argus/utils"
)

// ─────────────────────────────────────────────────────────────
// Step 2 — Passive Subdomain Enumeration
// ─────────────────────────────────────────────────────────────

// stepPassiveEnum runs Subfinder, Assetfinder, and Sublist3r in parallel.
// Returns true if the scan should be cancelled.
func stepPassiveEnum(c *Ctx) flowkit.StepResult {
	if skipped, cancelled := c.resumeOrSkip("passive_enum", "Step 2: Passive Subdomain Enumeration"); skipped {
		return flowkit.StepResult{Cancelled: cancelled}
	}
	writeEmptyFile(c.F.SubfinderOut)
	writeEmptyFile(c.F.AssetfinderOut)
	writeEmptyFile(c.F.Sublist3rOut)

	var passiveSkipped bool
	var subfinderOK, assetfinderOK, sublist3rOK bool
	var resultMu sync.Mutex

	passiveSettled, err := runWithSkipTracked(c, "passive enum", func(sCtx context.Context) error {
		var wg sync.WaitGroup
		wg.Add(3)

		go func() {
			defer wg.Done()
			logger.ToolStart("Subfinder")
			logger.FileDebug("subfinder input: domain=%s out=%s", c.Domain, c.F.SubfinderOut)
			if err := c.Tb.RunSubfinder(sCtx, c.Domain, c.F.SubfinderOut); err != nil {
				if sCtx.Err() == nil {
					logger.ToolFail("Subfinder", err.Error())
				}
			} else {
				resultMu.Lock()
				subfinderOK = true
				resultMu.Unlock()
				logger.ToolDone("Subfinder")
			}
		}()

		go func() {
			defer wg.Done()
			logger.ToolStart("Assetfinder")
			logger.FileDebug("assetfinder input: domain=%s out=%s", c.Domain, c.F.AssetfinderOut)
			if err := c.Tb.RunAssetfinder(sCtx, c.Domain, c.F.AssetfinderOut); err != nil {
				if sCtx.Err() == nil {
					logger.ToolFail("Assetfinder", err.Error())
				}
			} else {
				resultMu.Lock()
				assetfinderOK = true
				resultMu.Unlock()
				logger.ToolDone("Assetfinder")
			}
		}()

		go func() {
			defer wg.Done()
			logger.ToolStart("Sublist3r")
			logger.FileDebug("sublist3r input: domain=%s out=%s", c.Domain, c.F.Sublist3rOut)
			if err := c.Tb.RunSublist3r(sCtx, c.Domain, c.F.Sublist3rOut); err != nil {
				if c.Verbose && sCtx.Err() == nil {
					logger.ToolFail("Sublist3r", err.Error())
				}
				logger.FileDebug("sublist3r failed: %v", err)
			} else {
				resultMu.Lock()
				sublist3rOK = true
				resultMu.Unlock()
				logger.ToolDone("Sublist3r")
			}
		}()

		wg.Wait()
		return nil
	})

	if err == ErrToolSkipped {
		passiveSkipped = true
	}

	var subfinderCount, assetfinderCount, sublist3rCount int
	if !passiveSettled {
		logger.Warning("Passive enumeration exceeded skip grace window — deferring partial ingestion to avoid file races")
	} else {
		if c.ScanID > 0 {
			subfinderCount, _ = ingest.ParseSubdomainsFile(c.ScanID, c.F.SubfinderOut, "subfinder")
			assetfinderCount, _ = ingest.ParseSubdomainsFile(c.ScanID, c.F.AssetfinderOut, "assetfinder")
			sublist3rCount, _ = ingest.ParseSubdomainsFile(c.ScanID, c.F.Sublist3rOut, "sublist3r")
			totalPassive := subfinderCount + assetfinderCount + sublist3rCount
			label := ""
			if passiveSkipped {
				label = " (partial)"
			}
			logger.Result(totalPassive, "subdomains from passive sources%s", label)
		}

		subfinderCount, _ = utils.CountFileLines(c.F.SubfinderOut)
		assetfinderCount, _ = utils.CountFileLines(c.F.AssetfinderOut)
		sublist3rCount, _ = utils.CountFileLines(c.F.Sublist3rOut)
	}

	resultMu.Lock()
	anyOK := subfinderOK || assetfinderOK || sublist3rOK
	resultMu.Unlock()

	if passiveSkipped || anyOK || subfinderCount > 0 || assetfinderCount > 0 || sublist3rCount > 0 {
		c.markStepCompleteIfNoFailure("passive_enum")
	} else {
		c.markStepFailedSafe("passive_enum", fmt.Errorf("all passive enumeration tools failed"))
	}
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

// ─────────────────────────────────────────────────────────────
// Step 3 — Active Subdomain Enumeration (Amass)
// ─────────────────────────────────────────────────────────────

// stepActiveEnum runs Amass unless --skip-amass is set.
// Returns true if the scan should be cancelled.
func stepActiveEnum(c *Ctx) flowkit.StepResult {
	if skipped, cancelled := c.resumeOrSkip("active_enum", "Step 3: Active Subdomain Enumeration (Amass)"); skipped {
		return flowkit.StepResult{Cancelled: cancelled}
	}

	writeEmptyFile(c.F.AmassOut)

	if c.SkipAmass {
		logger.Skip("Skipping Amass (--skip-amass)")
		logger.FileDebug("amass skipped via --skip-amass flag")
		c.markStepCompleteSafe("active_enum")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}
	logger.ToolStart("Amass")
	logger.FileDebug("amass input: domain=%s out=%s", c.Domain, c.F.AmassOut)

	var amassSkipped bool
	if err := runWithSkip(c, "amass", func(sCtx context.Context) error {
		return c.Tb.RunAmassWithResolvers(sCtx, c.Domain, c.ResolversPath, c.F.AmassOut)
	}); err != nil {
		if err == ErrToolSkipped {
			amassSkipped = true
		} else if !c.cancelled() {
			logger.ToolFail("Amass", err.Error())
			c.markStepFailedSafe("active_enum", err)
		}
	}

	if c.ScanID > 0 {
		count, _ := ingest.ParseSubdomainsFile(c.ScanID, c.F.AmassOut, "amass")
		label := ""
		if amassSkipped {
			label = " (partial)"
		}
		logger.Result(count, "subdomains via Amass%s", label)
	}

	c.markStepCompleteIfNoFailure("active_enum")
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

// ─────────────────────────────────────────────────────────────
// Step 4 — GitHub Subdomain Discovery
// ─────────────────────────────────────────────────────────────

// stepGitHubRecon runs github-subdomains when a token is available.
// Returns true if the scan should be cancelled.
func stepGitHubRecon(c *Ctx) flowkit.StepResult {
	// Resume check first — consistent with every other step so a resumed
	// scan never re-marks an incomplete step behind a skip guard.
	if skipped, cancelled := c.resumeOrSkip("github_recon", "Step 4: GitHub Subdomain Discovery"); skipped {
		return flowkit.StepResult{Cancelled: cancelled}
	}

	writeEmptyFile(c.F.GithubSubsOut)

	if c.GitHubToken == "" {
		logger.Skip("Skipping GitHub Recon (set api_keys.github or --github-token)")
		logger.Warning("Set api_keys.github in config.yaml or pass --github-token flag for GitHub recon")
		logger.FileDebug("github_recon skipped: no token provided")
		c.markStepCompleteIfNoFailure("github_recon")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}
	logger.ToolStart("github-subdomains")
	logger.FileDebug("github-subdomains input: domain=%s token_len=%d out=%s", c.Domain, len(c.GitHubToken), c.F.GithubSubsOut)

	var githubSkipped bool
	if err := runWithSkip(c, "github-subdomains", func(sCtx context.Context) error {
		return c.Tb.RunGithubSubdomains(sCtx, c.Domain, c.GitHubToken, c.F.GithubSubsOut)
	}); err != nil {
		if err == ErrToolSkipped {
			githubSkipped = true
		} else if !c.cancelled() {
			c.markStepFailedSafe("github_recon", err)
			logger.ToolFail("github-subdomains", err.Error())
		}
	} else {
		logger.ToolDone("github-subdomains")
	}

	if c.ScanID > 0 {
		count, _ := ingest.ParseSubdomainsFile(c.ScanID, c.F.GithubSubsOut, "github")
		label := ""
		if githubSkipped {
			label = " (partial)"
		}
		logger.Result(count, "subdomains via GitHub%s", label)
	}

	c.markStepCompleteIfNoFailure("github_recon")
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

// ─────────────────────────────────────────────────────────────
// Step 5 — Search-Engine Dorking (Uncover)
// ─────────────────────────────────────────────────────────────

// stepSearchEngineRecon runs Uncover unless --skip-uncover is set.
// Returns true if the scan should be cancelled.
func stepSearchEngineRecon(c *Ctx) flowkit.StepResult {
	if skipped, cancelled := c.resumeOrSkip("search_engine_recon", "Step 5: Search Engine Dorking"); skipped {
		return flowkit.StepResult{Cancelled: cancelled}
	}

	writeEmptyFile(c.F.UncoverOut)
	writeEmptyFile(c.F.UncoverHostsOut)
	writeEmptyFile(c.F.UncoverURLsOut)
	removeFileIfExists(c.F.UncoverOut + ".ssl.tmp")

	if c.SkipUncover {
		logger.Skip("Skipping Uncover (--skip-uncover)")
		c.markStepCompleteSafe("search_engine_recon")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	if !c.Tb.HasUncoverKeys() {
		logger.Skip("Skipping Uncover (no uncover API keys configured)")
		logger.FileDebug("search_engine_recon skipped: no uncover API keys configured")
		c.markStepCompleteIfNoFailure("search_engine_recon")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	logger.ToolStart("Uncover")
	uncoverErr, uncoverSkipped := runUncoverQueries(c)
	if uncoverErr == nil && !uncoverSkipped && !c.cancelled() {
		logger.ToolDone("Uncover")
	}

	ingestUncoverResults(c, uncoverSkipped)

	// Extract hostnames and explicit URLs so DNS consolidation & URL consolidation can merge them.
	extractUncoverHosts(c.F.UncoverOut, c.F.UncoverHostsOut, c.Domain, c)
	extractUncoverURLs(c.F.UncoverOut, c.F.UncoverURLsOut, c.Domain, c)

	c.markStepCompleteIfNoFailure("search_engine_recon")
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

func runUncoverQueries(c *Ctx) (uncoverErr error, uncoverSkipped bool) {
	uncoverErr = runWithSkip(c, "uncover", func(sCtx context.Context) error {
		return c.Tb.RunUncover(sCtx, c.Domain, c.F.UncoverOut)
	})
	if uncoverErr != nil {
		if uncoverErr == ErrToolSkipped || errors.Is(uncoverErr, tools.ErrNoUncoverKeys) {
			if errors.Is(uncoverErr, tools.ErrNoUncoverKeys) {
				logger.Skip("Skipping Uncover (no uncover API keys configured)")
			}
			uncoverSkipped = true
		} else if !c.cancelled() {
			c.markStepFailedSafe("search_engine_recon", uncoverErr)
			logger.ToolFail("Uncover", uncoverErr.Error())
		}
		return uncoverErr, uncoverSkipped
	}
	if !c.cancelled() && c.Domain != "" {
		// Also query TLS certificate subjects (`ssl:"domain"`) to surface IPs/hosts
		// covered by target certs that passive hostname queries miss.
		sslOut := c.F.UncoverOut + ".ssl.tmp"
		sslErr := runWithSkip(c, "uncover (ssl certs)", func(sCtx context.Context) error {
			return c.Tb.RunUncoverQuery(sCtx, fmt.Sprintf(`ssl:"%s"`, c.Domain), sslOut)
		})
		if sslErr == ErrToolSkipped {
			uncoverSkipped = true
		} else if sslErr != nil && !c.cancelled() {
			logger.Warning("Uncover SSL certificate query failed (%v) — keeping hostname query results", sslErr)
			logger.FileDebug("uncover ssl query failed: %v", sslErr)
		}
		if utils.FileExists(sslOut) {
			_ = utils.MergeAndDeduplicate([]string{c.F.UncoverOut, sslOut}, c.F.UncoverOut)
			_ = utils.FilterFileLines(c.F.UncoverOut, func(l string) bool { return l != "" })
		}
		removeFileIfExists(sslOut)
	}
	return uncoverErr, uncoverSkipped
}

func ingestUncoverResults(c *Ctx, uncoverSkipped bool) {
	if c.ScanID <= 0 {
		return
	}
	scopedUncover, cleanupUncover, fErr := c.filterUncoverFileToScope(c.F.UncoverOut)
	if fErr != nil {
		scopedUncover = c.F.UncoverOut
		cleanupUncover = func() {}
	}
	subs, ports, _ := ingest.ParseUncoverOutput(c.ScanID, scopedUncover, c.Domain)
	cleanupUncover()
	label := ""
	if uncoverSkipped {
		label = " (partial)"
	}
	logger.Result(subs, "hosts via search engine dorking (%d open ports discovered)%s", ports, label)
}
