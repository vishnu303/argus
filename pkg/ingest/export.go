package ingest

// export.go owns the DB→text-file exporters (final_files/* and SUMMARY.txt).
// These functions were extracted from utils/export.go as part of the §3.4
// leaf-package inversion so utils could drop its pkg/database import. The
// public file-name constants and the canonical severity ordering stay in
// utils because they are shared with non-DB callers; ingest reads them via
// the utils.* getters.

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/utils"
)

// exportManifest describes each exported file for the SUMMARY.txt listing.
var exportManifest = []struct{ File, Desc string }{
	{utils.FileFinalSubdomains, "All discovered subdomains"},
	{utils.FileLiveSubdomains, "Live/responsive subdomains (with IP)"},
	{utils.FileOpenPorts, "Open ports (host:port proto/service)"},
	{utils.FileAllURLs, "All discovered URLs with status codes"},
	{utils.FileURLs200, "URLs returning HTTP 200 OK"},
	{utils.FileVulnerabilities, "All vulnerabilities (detailed)"},
	{utils.FileVulnCriticalHigh, "Critical/High severity vulns only"},
	{utils.FileEndpoints, "All discovered endpoints (with method)"},
	{utils.FileEndpointsInteresting, "Interesting endpoints (API, admin, etc.)"},
	{utils.FileGFSecrets, "JS secrets from JavaScript deep analysis"},
	{utils.FileNucleiVulns, "Nuclei infra scan raw output"},
	{utils.FileNucleiURLVulns, "Nuclei URL scan raw output"},
	{utils.FileDalfoxXSS, "Dalfox XSS scan structured JSONL output"},
}

// exportFileWriter wraps buffered line writing with explicit flush, sync, and close.
type exportFileWriter struct {
	f      *os.File
	w      *bufio.Writer
	closed bool
}

func openExportWriter(filePath string) (*exportFileWriter, error) {
	f, err := os.Create(filePath)
	if err != nil {
		return nil, err
	}
	return &exportFileWriter{f: f, w: bufio.NewWriter(f)}, nil
}

func (ew *exportFileWriter) writeLine(line string) error {
	if _, err := ew.w.WriteString(line + "\n"); err != nil {
		return err
	}
	return nil
}

func (ew *exportFileWriter) close() error {
	if ew.closed {
		return nil
	}
	ew.closed = true
	if err := ew.w.Flush(); err != nil {
		_ = ew.f.Close()
		return err
	}
	_ = ew.f.Sync()
	return ew.f.Close()
}

func (ew *exportFileWriter) abort() {
	if !ew.closed {
		ew.closed = true
		_ = ew.f.Close()
	}
}

func writeAndSync(filePath string, lines []string) error {
	ew, err := openExportWriter(filePath)
	if err != nil {
		return err
	}
	for _, line := range lines {
		if err := ew.writeLine(line); err != nil {
			ew.abort()
			return err
		}
	}
	return ew.close()
}

// ExportResults exports all scan results to text files in the result directory.
func ExportResults(scanID int64, resultDir string) error {
	return ExportResultsContext(context.Background(), scanID, resultDir)
}

// ExportResultsContext exports all scan results to text files using ctx.
func ExportResultsContext(ctx context.Context, scanID int64, resultDir string) error {
	if err := os.MkdirAll(resultDir, 0755); err != nil {
		return err
	}

	if err := exportSubdomainsCtx(ctx, scanID, resultDir); err != nil {
		return fmt.Errorf("export subdomains: %w", err)
	}
	if err := exportLiveSubdomainsCtx(ctx, scanID, resultDir); err != nil {
		return fmt.Errorf("export live subdomains: %w", err)
	}
	if err := exportPortsCtx(ctx, scanID, resultDir); err != nil {
		return fmt.Errorf("export ports: %w", err)
	}
	if err := exportURLsCtx(ctx, scanID, resultDir); err != nil {
		return fmt.Errorf("export urls: %w", err)
	}
	if err := exportVulnerabilitiesCtx(ctx, scanID, resultDir); err != nil {
		return fmt.Errorf("export vulns: %w", err)
	}
	if err := exportEndpointsCtx(ctx, scanID, resultDir); err != nil {
		return fmt.Errorf("export endpoints: %w", err)
	}

	return nil
}

// ExportSubdomains exports all subdomains to a text file.
func ExportSubdomains(scanID int64, resultDir string) error {
	return exportSubdomainsCtx(context.Background(), scanID, resultDir)
}

func exportSubdomainsCtx(ctx context.Context, scanID int64, resultDir string) error {
	ew, err := openExportWriter(filepath.Join(resultDir, utils.FileFinalSubdomains))
	if err != nil {
		return err
	}
	defer ew.abort()

	if err := database.StreamSubdomains(ctx, scanID, database.PageQueryOptions{}, func(s database.Subdomain) error {
		return ew.writeLine(s.Domain)
	}); err != nil {
		return err
	}
	return ew.close()
}

// ExportLiveSubdomains exports only live subdomains.
// Format: "domain,ip" when IP is known, otherwise just "domain".
func ExportLiveSubdomains(scanID int64, resultDir string) error {
	return exportLiveSubdomainsCtx(context.Background(), scanID, resultDir)
}

func exportLiveSubdomainsCtx(ctx context.Context, scanID int64, resultDir string) error {
	ew, err := openExportWriter(filepath.Join(resultDir, utils.FileLiveSubdomains))
	if err != nil {
		return err
	}
	defer ew.abort()

	if err := database.StreamSubdomains(ctx, scanID, database.PageQueryOptions{LiveOnly: true}, func(s database.Subdomain) error {
		if s.IPAddress != "" {
			return ew.writeLine(fmt.Sprintf("%s,%s", s.Domain, s.IPAddress))
		}
		return ew.writeLine(s.Domain)
	}); err != nil {
		return err
	}
	return ew.close()
}

// ExportPorts exports open ports.
// Format: "host:port (protocol/service)" — one file with full detail.
func ExportPorts(scanID int64, resultDir string) error {
	return exportPortsCtx(context.Background(), scanID, resultDir)
}

func exportPortsCtx(ctx context.Context, scanID int64, resultDir string) error {
	ew, err := openExportWriter(filepath.Join(resultDir, utils.FileOpenPorts))
	if err != nil {
		return err
	}
	defer ew.abort()

	if err := database.StreamPorts(ctx, scanID, database.PageQueryOptions{}, func(p database.Port) error {
		service := p.Service
		if service == "" {
			service = "unknown"
		}
		return ew.writeLine(fmt.Sprintf("%s:%d (%s/%s)", p.Host, p.Port, p.Protocol, service))
	}); err != nil {
		return err
	}
	return ew.close()
}

// ExportURLs exports discovered URLs.
// all_urls.txt — all URLs with inline status code.
// urls_200.txt  — 200 OK URLs only.
func ExportURLs(scanID int64, resultDir string) error {
	return exportURLsCtx(context.Background(), scanID, resultDir)
}

func exportURLsCtx(ctx context.Context, scanID int64, resultDir string) error {
	allW, err := openExportWriter(filepath.Join(resultDir, utils.FileAllURLs))
	if err != nil {
		return err
	}
	defer allW.abort()

	okW, err := openExportWriter(filepath.Join(resultDir, utils.FileURLs200))
	if err != nil {
		return err
	}
	defer okW.abort()

	if err := database.StreamURLs(ctx, scanID, database.PageQueryOptions{}, func(u database.URL) error {
		if u.StatusCode > 0 {
			if err := allW.writeLine(fmt.Sprintf("[%d] %s", u.StatusCode, u.URL)); err != nil {
				return err
			}
			if u.StatusCode == 200 {
				return okW.writeLine(u.URL)
			}
			return nil
		}
		return allW.writeLine(u.URL)
	}); err != nil {
		return err
	}
	if err := allW.close(); err != nil {
		return err
	}
	return okW.close()
}

// ExportVulnerabilities exports vulnerabilities.
// vulnerabilities.txt              — all vulns in detailed block format.
// vulnerabilities_critical_high.txt — critical/high only, compact format.
func ExportVulnerabilities(scanID int64, resultDir string) error {
	return exportVulnerabilitiesCtx(context.Background(), scanID, resultDir)
}

func exportVulnerabilitiesCtx(ctx context.Context, scanID int64, resultDir string) error {
	allW, err := openExportWriter(filepath.Join(resultDir, utils.FileVulnerabilities))
	if err != nil {
		return err
	}
	defer allW.abort()

	critW, err := openExportWriter(filepath.Join(resultDir, utils.FileVulnCriticalHigh))
	if err != nil {
		return err
	}
	defer critW.abort()

	if err := database.StreamVulnerabilities(ctx, scanID, database.PageQueryOptions{}, func(v database.Vulnerability) error {
		lines := []string{
			"================================================================================",
			fmt.Sprintf("[%s] %s", strings.ToUpper(v.Severity), v.Name),
			"================================================================================",
			fmt.Sprintf("Host:     %s", v.Host),
		}
		if v.URL != "" {
			lines = append(lines, fmt.Sprintf("URL:      %s", v.URL))
		}
		if v.TemplateID != "" {
			lines = append(lines, fmt.Sprintf("Template: %s", v.TemplateID))
		}
		if v.Description != "" {
			lines = append(lines, fmt.Sprintf("Description:\n%s", v.Description))
		}
		if v.Evidence != "" {
			lines = append(lines, fmt.Sprintf("Evidence:\n%s", v.Evidence))
		}
		lines = append(lines, "")
		for _, line := range lines {
			if err := allW.writeLine(line); err != nil {
				return err
			}
		}

		if strings.EqualFold(v.Severity, "critical") || strings.EqualFold(v.Severity, "high") {
			if err := critW.writeLine(fmt.Sprintf("[%s] %s", strings.ToUpper(v.Severity), v.Name)); err != nil {
				return err
			}
			if err := critW.writeLine(fmt.Sprintf("  Host: %s", v.Host)); err != nil {
				return err
			}
			if v.URL != "" {
				if err := critW.writeLine(fmt.Sprintf("  URL:  %s", v.URL)); err != nil {
					return err
				}
			}
			if err := critW.writeLine(""); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err := allW.close(); err != nil {
		return err
	}
	return critW.close()
}

// ExportEndpoints exports API endpoints.
// endpoints.txt             — all endpoints with method inline.
// endpoints_interesting.txt — filtered to API, admin, auth, etc.
func ExportEndpoints(scanID int64, resultDir string) error {
	return exportEndpointsCtx(context.Background(), scanID, resultDir)
}

func exportEndpointsCtx(ctx context.Context, scanID int64, resultDir string) error {
	allW, err := openExportWriter(filepath.Join(resultDir, utils.FileEndpoints))
	if err != nil {
		return err
	}
	defer allW.abort()

	intW, err := openExportWriter(filepath.Join(resultDir, utils.FileEndpointsInteresting))
	if err != nil {
		return err
	}
	defer intW.abort()

	patterns := utils.InterestingEndpointsPatterns()
	if err := database.StreamEndpoints(ctx, scanID, database.PageQueryOptions{}, func(e database.Endpoint) error {
		line := e.URL
		if e.Method != "" {
			line = fmt.Sprintf("%s %s", e.Method, e.URL)
		}
		if err := allW.writeLine(line); err != nil {
			return err
		}
		urlLower := strings.ToLower(e.URL)
		for _, pattern := range patterns {
			if strings.Contains(urlLower, pattern) {
				return intW.writeLine(line)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err := allW.close(); err != nil {
		return err
	}
	return intW.close()
}

// ExportSummary creates a summary text file
func ExportSummary(scanID int64, resultDir string, target string) error {
	stats, err := database.GetScanStats(scanID)
	if err != nil {
		return err
	}

	path := filepath.Join(resultDir, utils.FileSummary)
	var lines []string

	lines = append(lines, "================================================================================")
	lines = append(lines, "                         ARGUS SCAN SUMMARY")
	lines = append(lines, "================================================================================")
	lines = append(lines, fmt.Sprintf("\nTarget: %s", target))
	lines = append(lines, fmt.Sprintf("Scan ID: %d\n", scanID))

	lines = append(lines, "STATISTICS")
	lines = append(lines, "----------")
	lines = append(lines, fmt.Sprintf("Total Subdomains:    %d", stats.TotalSubdomains))
	lines = append(lines, fmt.Sprintf("Live Subdomains:     %d", stats.LiveSubdomains))
	lines = append(lines, fmt.Sprintf("Open Ports:          %d", stats.TotalPorts))
	lines = append(lines, fmt.Sprintf("URLs Discovered:     %d", stats.TotalURLs))
	lines = append(lines, fmt.Sprintf("Endpoints Found:     %d", stats.TotalEndpoints))

	lines = append(lines, "\nVULNERABILITIES")
	lines = append(lines, "---------------")
	totalVulns := 0

	// Canonical severities first, then any non-standard ones (dedup-guarded).
	printed := make(map[string]bool)
	for _, sev := range utils.SeverityOrder() {
		if count, ok := stats.Vulnerabilities[sev]; ok {
			lines = append(lines, fmt.Sprintf("%-10s: %d", strings.ToUpper(sev), count))
			totalVulns += count
			printed[sev] = true
		}
	}
	for sev, count := range stats.Vulnerabilities {
		if !printed[sev] {
			lines = append(lines, fmt.Sprintf("%-10s: %d", strings.ToUpper(sev), count))
			totalVulns += count
			printed[sev] = true
		}
	}
	lines = append(lines, fmt.Sprintf("%-10s: %d", "TOTAL", totalVulns))

	lines = append(lines, "\nOUTPUT FILES  (all files are inside final_files/)")
	lines = append(lines, "------------")
	for _, entry := range exportManifest {
		lines = append(lines, fmt.Sprintf("%-34s - %s", entry.File, entry.Desc))
	}
	lines = append(lines, "")
	lines = append(lines, "Raw tool outputs are in intermediate_files/ (subfinder, gau, httpx, etc.)")

	lines = append(lines, "\n================================================================================")
	lines = append(lines, "Generated by Argus - https://github.com/vishnu303/argus")
	lines = append(lines, "================================================================================")

	return writeAndSync(path, lines)
}
