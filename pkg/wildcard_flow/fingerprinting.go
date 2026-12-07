package wildcard_flow

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/flowkit"
	"github.com/vishnu303/argus/pkg/ingest"
	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/notify"
	"github.com/vishnu303/argus/utils"
)

// Phase 5 — Fingerprinting (Step 21)
//
// Runs technology fingerprinting and WAF detection safely at the very end
// to prevent WAF blocks from affecting prior discovery or vulnerability scanning.

// stepFingerprinting runs httpx for tech-detect and nuclei for WAF detection.
func stepFingerprinting(c *Ctx) flowkit.StepResult {
	if skipped, cancelled := c.resumeOrSkip("tech_waf_fingerprinting", "Step 21: Technology & WAF Fingerprinting"); skipped {
		return flowkit.StepResult{Cancelled: cancelled}
	}

	writeEmptyFile(c.F.HttpxTechOut)
	writeEmptyFile(c.F.NucleiWafOut)

	if c.SkipFingerprint {
		logger.Skip("Skipping Fingerprinting (--skip-fingerprint)")
		c.markStepCompleteIfNoFailure("tech_waf_fingerprinting")
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	// 1. HTTPX Tech Detection — reuse Step 9 / reprobe fingerprints in HttpxOut
	// when present, only probing any live hosts missing from HttpxOut.
	if utils.FileExists(c.F.HttpxLiveHosts) {
		runTechFingerprinting(c)
		if c.ScanID > 0 && utils.FileExists(c.F.HttpxTechOut) {
			if _, err := ingest.ParseHttpxOutput(c.ScanID, c.F.HttpxTechOut); err != nil {
				logger.FileDebug("stepFingerprinting: ParseHttpxOutput failed: %v", err)
			}
		}
	} else {
		logger.ToolSkip("HTTPX Tech Detection", "no live hosts")
	}

	if c.cancelled() {
		return flowkit.StepResult{Cancelled: true}
	}

	// 2. Nuclei WAF Detection
	if utils.FileExists(c.F.HttpxLiveHosts) {
		logger.ToolStart("Nuclei WAF Detection")

		// Snapshot known vulnerabilities to avoid duplicate notifications on resume
		knownVulnIDs := snapshotVulnIDs(c.ScanID)

		var wafSkipped bool
		if err := runWithSkip(c, "nuclei-waf", func(sCtx context.Context) error {
			return c.Tb.RunNucleiWAF(sCtx, c.F.HttpxLiveHosts, c.F.NucleiWafOut)
		}); err != nil {
			if err == ErrToolSkipped {
				wafSkipped = true
			} else {
				c.markStepFailedSafe("tech_waf_fingerprinting", err)
				logger.ToolFail("Nuclei WAF Detection", err.Error())
			}
		}

		if c.ScanID > 0 && (utils.FileExists(c.F.NucleiWafOut) || wafSkipped) {
			count, _ := ingest.ParseNucleiOutput(c.ScanID, c.F.NucleiWafOut)
			label := ""
			if wafSkipped {
				label = " (partial)"
			}
			logger.Result(count, "WAF/firewall products identified%s", label)

			if count > 0 && c.Notifier != nil {
				sendWafNotifications(c, notify.Finding{
					Target:    c.Domain,
					Type:      "waf",
					Timestamp: time.Now(),
				}, knownVulnIDs)
			}
		}
	}

	// 3. Log detailed findings summary
	logFingerprintSummary(c)

	c.markStepCompleteIfNoFailure("tech_waf_fingerprinting")
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

// runTechFingerprinting builds HttpxTechOut by reusing tech-detect records
// already collected during Step 9 (HttpxOut) and reprobes, invoking httpx only
// for live hosts not yet present in HttpxOut.
func runTechFingerprinting(c *Ctx) {
	liveHosts, _ := utils.ReadNonEmptyLines(c.F.HttpxLiveHosts)
	if len(liveHosts) == 0 {
		logger.ToolSkip("HTTPX Tech Detection", "no live hosts")
		return
	}

	covered, reusedLines := collectExistingHttpxTechLines(c.F.HttpxOut)
	var missing []string
	for _, h := range liveHosts {
		key := strings.ToLower(strings.TrimSpace(h))
		if key != "" && !covered[key] {
			missing = append(missing, h)
		}
	}

	if len(reusedLines) > 0 {
		_ = utils.WriteLines(c.F.HttpxTechOut, reusedLines)
	}

	if len(missing) == 0 {
		logger.Info("HTTPX Tech Detection: reused fingerprints from %d live host records", len(reusedLines))
		return
	}

	inputPath := c.F.HttpxLiveHosts
	tmpMissing := ""
	tmpOut := ""
	if len(reusedLines) > 0 {
		if f, err := os.CreateTemp(filepath.Dir(c.F.HttpxTechOut), "httpx_tech_missing_*.txt"); err == nil {
			tmpMissing = f.Name()
			_ = f.Close()
			if wErr := utils.WriteLines(tmpMissing, missing); wErr == nil {
				inputPath = tmpMissing
			} else {
				_ = os.Remove(tmpMissing)
				tmpMissing = ""
			}
		}
		if f, err := os.CreateTemp(filepath.Dir(c.F.HttpxTechOut), "httpx_tech_delta_*.json"); err == nil {
			tmpOut = f.Name()
			_ = f.Close()
		}
	}
	if tmpMissing != "" {
		defer os.Remove(tmpMissing)
	}
	if tmpOut != "" {
		defer os.Remove(tmpOut)
	}

	outTarget := c.F.HttpxTechOut
	if tmpOut != "" {
		outTarget = tmpOut
	}

	logger.ToolStart("HTTPX Tech Detection")
	if err := runWithSkip(c, "httpx-tech", func(sCtx context.Context) error {
		return c.Tb.RunHttpxFingerprint(sCtx, inputPath, outTarget)
	}); err != nil {
		if err != ErrToolSkipped {
			c.markStepFailedSafe("tech_waf_fingerprinting", err)
			logger.ToolFail("HTTPX Tech Detection", err.Error())
		}
	}

	if tmpOut != "" && utils.FileExists(tmpOut) {
		appendFileLines(tmpOut, c.F.HttpxTechOut)
	}
}

func collectExistingHttpxTechLines(httpxOutPath string) (map[string]bool, []string) {
	covered := make(map[string]bool)
	if !utils.FileExists(httpxOutPath) {
		return covered, nil
	}
	f, err := os.Open(httpxOutPath)
	if err != nil {
		return covered, nil
	}
	defer f.Close()

	var lines []string
	seenLine := make(map[string]bool)
	scanner := utils.NewLargeScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil || rec.URL == "" {
			continue
		}
		covered[strings.ToLower(strings.TrimSpace(rec.URL))] = true
		if !seenLine[line] {
			seenLine[line] = true
			lines = append(lines, line)
		}
	}
	return covered, lines
}

func appendFileLines(srcPath, dstPath string) {
	in, err := os.Open(srcPath)
	if err != nil {
		return
	}
	defer in.Close()

	out, err := os.OpenFile(dstPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer out.Close()

	scanner := utils.NewLargeScanner(in)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			_, _ = out.WriteString(line + "\n")
		}
	}
}

// sendWafNotifications sends alerts explicitly for WAF findings
func sendWafNotifications(c *Ctx, base notify.Finding, knownVulnIDs map[int64]bool) {
	vulns, _ := database.GetVulnerabilities(c.ScanID)
	for _, v := range vulns {
		if knownVulnIDs != nil && knownVulnIDs[v.ID] {
			continue
		}

		if strings.Contains(strings.ToLower(v.TemplateID), "waf") || strings.Contains(strings.ToLower(v.Name), "waf") {
			if err := c.Notifier.SendFinding(notify.Finding{
				Target:      base.Target,
				Type:        base.Type,
				Name:        v.Name,
				Severity:    "info",
				Description: v.Description,
				URL:         v.URL,
				TemplateID:  v.TemplateID,
				Timestamp:   base.Timestamp,
			}); err != nil {
				logger.Warning("Failed to send WAF notification: %v", err)
			}
		}
	}
}

// logFingerprintSummary prints a breakdown of detected WAFs (with hosts) and
// technologies after Step 21 completes, so the user can see results at a glance.
func logFingerprintSummary(c *Ctx) {
	// WAF breakdown: group by WAF name (matcher field) → hosts
	if c.ScanID > 0 {
		vulns, _ := database.GetVulnerabilities(c.ScanID)
		wafHosts := make(map[string][]string) // waf-name → [host1, host2, ...]
		for _, v := range vulns {
			if !strings.Contains(strings.ToLower(v.TemplateID), "waf") {
				continue
			}
			wafName := strings.ToUpper(v.Matcher)
			if wafName == "" {
				wafName = "UNKNOWN"
			}
			host := v.Host
			// Deduplicate hosts per WAF
			if !slices.Contains(wafHosts[wafName], host) {
				wafHosts[wafName] = append(wafHosts[wafName], host)
			}
		}
		if len(wafHosts) > 0 {
			for waf, hosts := range wafHosts {
				logger.Info("  ▸ %s → %s", waf, strings.Join(hosts, ", "))
			}
		}
	}

	// Tech breakdown: parse httpx tech JSON and collect unique technologies
	if utils.FileExists(c.F.HttpxTechOut) {
		techCounts := parseTechSummary(c.F.HttpxTechOut)
		if len(techCounts) > 0 {
			var parts []string
			for tech := range techCounts {
				parts = append(parts, tech)
			}
			slices.Sort(parts)
			// Print in compact groups of ~6 technologies per line for readability
			for i := 0; i < len(parts); i += 6 {
				end := i + 6
				if end > len(parts) {
					end = len(parts)
				}
				logger.Info("  ▸ %s", strings.Join(parts[i:end], ", "))
			}
		}
	}
}

// parseTechSummary reads httpx JSON output and returns a map of technology → host count.
func parseTechSummary(filePath string) map[string]int {
	file, err := os.Open(filePath)
	if err != nil {
		return nil
	}
	defer file.Close()

	techCounts := make(map[string]int)
	scanner := utils.NewLargeScanner(file)

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		var result struct {
			Tech []string `json:"tech"`
		}
		if err := json.Unmarshal([]byte(line), &result); err != nil {
			continue
		}
		for _, t := range result.Tech {
			techCounts[t]++
		}
	}
	return techCounts
}
