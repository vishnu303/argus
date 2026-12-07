package report_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/report"
)

func TestReportGenerationAndExport(t *testing.T) {
	// Initialize temporary database
	dbFile := filepath.Join(t.TempDir(), "test_report.db")
	if err := database.Initialize(dbFile); err != nil {
		t.Fatalf("failed to initialize test database: %v", err)
	}
	defer func() {
		database.Close()
		os.Remove(dbFile)
	}()

	// Seed scan data
	scan, err := database.CreateScan("example.com", "wildcard", t.TempDir(), "{}")
	if err != nil {
		t.Fatalf("failed to create scan: %v", err)
	}

	// Add subdomains
	if err := database.AddSubdomains(scan.ID, []string{"www.example.com"}, "test"); err != nil {
		t.Fatalf("failed to add subdomain: %v", err)
	}
	if err := database.UpdateSubdomainLive(scan.ID, "www.example.com", true, "1.2.3.4"); err != nil {
		t.Fatalf("failed to update subdomain live: %v", err)
	}

	// Add port
	if err := database.AddPorts(scan.ID, []database.Port{{Host: "www.example.com", Port: 443, Protocol: "tcp", Service: "https"}}); err != nil {
		t.Fatalf("failed to add port: %v", err)
	}

	// Add URL
	if err := database.AddURL(scan.ID, database.URLRecord{RawURL: "https://www.example.com/", StatusCode: 200, ContentType: "text/html", Title: "Example Domain", Tech: `["wordpress"]`, Source: "httpx"}); err != nil {
		t.Fatalf("failed to add URL: %v", err)
	}

	// Add vuln
	if err := database.AddVulnerability(scan.ID, database.VulnRecord{Host: "www.example.com", URL: "https://www.example.com/", TemplateID: "test-cve", Name: "Test Vuln", Severity: "high", Description: "A test vuln", Matcher: "pattern", Evidence: "evidence line"}); err != nil {
		t.Fatalf("failed to add vuln: %v", err)
	}

	// Add endpoint
	if err := database.AddEndpoints(scan.ID, []database.Endpoint{{URL: "https://www.example.com/api", Method: "GET", Source: "katana"}}); err != nil {
		t.Fatalf("failed to add endpoint: %v", err)
	}

	// Generate report
	rpt, err := report.Generate(scan.ID)
	if err != nil {
		t.Fatalf("failed to generate report: %v", err)
	}

	if rpt.Scan.Target != "example.com" {
		t.Errorf("expected target example.com, got %q", rpt.Scan.Target)
	}

	// Export formats
	formats := []report.ReportFormat{report.FormatMarkdown, report.FormatJSON, report.FormatHTML, report.FormatText}
	for _, fmtStr := range formats {
		outPath := filepath.Join(t.TempDir(), "report"+report.ExtensionFor(string(fmtStr)))
		if err := rpt.Export(fmtStr, outPath); err != nil {
			t.Errorf("failed to export format %s: %v", fmtStr, err)
		}

		// Verify file exists and is not empty
		info, err := os.Stat(outPath)
		if err != nil {
			t.Errorf("exported file not found for format %s: %v", fmtStr, err)
		} else if info.Size() == 0 {
			t.Errorf("exported file is empty for format %s", fmtStr)
		}
	}
}

func TestMarkdownTableEscaping(t *testing.T) {
	// Initialize temporary database
	dbFile := filepath.Join(t.TempDir(), "test_md_escape.db")
	if err := database.Initialize(dbFile); err != nil {
		t.Fatalf("failed to initialize test database: %v", err)
	}
	defer func() {
		database.Close()
		os.Remove(dbFile)
	}()

	scan, err := database.CreateScan("example.com", "wildcard", t.TempDir(), "{}")
	if err != nil {
		t.Fatalf("failed to create scan: %v", err)
	}

	// Add subdomain with dangerous markdown chars: |, `, *
	if err := database.AddSubdomains(scan.ID, []string{"www.example|portal`code*bold.com"}, "test"); err != nil {
		t.Fatalf("failed to add subdomain: %v", err)
	}
	if err := database.UpdateSubdomainLive(scan.ID, "www.example|portal`code*bold.com", true, "1.2.3.4"); err != nil {
		t.Fatalf("failed to update subdomain live: %v", err)
	}

	rpt, err := report.Generate(scan.ID)
	if err != nil {
		t.Fatalf("failed to generate report: %v", err)
	}

	outPath := filepath.Join(t.TempDir(), "report.md")
	if err := rpt.Export(report.FormatMarkdown, outPath); err != nil {
		t.Fatalf("failed to export markdown: %v", err)
	}

	content, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("failed to read exported markdown: %v", err)
	}

	contentStr := string(content)
	// Must contain escaped versions: \|, \`, \*
	expected := []string{`www.example\|portal\` + "`" + `code\*bold.com`}
	for _, exp := range expected {
		if !strings.Contains(contentStr, exp) {
			t.Errorf("expected escaped content %q in markdown report, but not found. Report content:\n%s", exp, contentStr)
		}
	}
}

func TestReportEmptySlices(t *testing.T) {
	// Initialize temporary database
	dbFile := filepath.Join(t.TempDir(), "test_empty_report.db")
	if err := database.Initialize(dbFile); err != nil {
		t.Fatalf("failed to initialize test database: %v", err)
	}
	defer func() {
		database.Close()
		os.Remove(dbFile)
	}()

	scan, err := database.CreateScan("empty.com", "wildcard", t.TempDir(), "{}")
	if err != nil {
		t.Fatalf("failed to create scan: %v", err)
	}

	rpt, err := report.Generate(scan.ID)
	if err != nil {
		t.Fatalf("failed to generate report: %v", err)
	}

	outPath := filepath.Join(t.TempDir(), "report.json")
	if err := rpt.Export(report.FormatJSON, outPath); err != nil {
		t.Fatalf("failed to export json: %v", err)
	}

	content, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("failed to read exported json: %v", err)
	}

	contentStr := string(content)
	// Assert JSON contains empty arrays, not nulls
	emptyArrays := []string{
		`"subdomains": []`,
		`"live_subdomains": []`,
		`"ports": []`,
		`"urls": []`,
		`"top_targets": []`,
		`"vulnerabilities": []`,
		`"endpoints": []`,
	}
	for _, arr := range emptyArrays {
		if !strings.Contains(contentStr, arr) {
			t.Errorf("expected JSON to contain empty array %q, got: %s", arr, contentStr)
		}
	}
}

func TestExportMarkdown_EscapesTripleBackticks(t *testing.T) {
	dbFile := filepath.Join(t.TempDir(), "test_md_fence.db")
	if err := database.Initialize(dbFile); err != nil {
		t.Fatalf("database.Initialize: %v", err)
	}
	defer func() {
		database.Close()
		os.Remove(dbFile)
	}()

	scan, err := database.CreateScan("fence.example.com", "wildcard", t.TempDir(), "{}")
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if err := database.AddVulnerability(scan.ID, database.VulnRecord{
		Host:       "app.fence.example.com",
		URL:        "https://app.fence.example.com/xss",
		TemplateID: "xss-1",
		Name:       "Fence XSS",
		Severity:   "high",
		Evidence:   "Payload:\n```html\n<script>alert(1)</script>\n```",
	}); err != nil {
		t.Fatal(err)
	}

	outPath := filepath.Join(t.TempDir(), "report.md")
	if _, err := report.ExportScan(context.Background(), scan.ID, report.FormatMarkdown, outPath); err != nil {
		t.Fatalf("ExportScan markdown: %v", err)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "````\nPayload:\n```html") {
		t.Errorf("expected 4-backtick outer fence escaping triple backticks in markdown:\n%s", string(data))
	}
}

func TestPhase4_ReportNilGuardsAndFormatParity(t *testing.T) {
	// 1. Nil Scan/Stats must not panic in QuickSummary or Export.
	partial := &report.Report{}
	if qs := partial.QuickSummary(); !strings.Contains(qs, "Target:") {
		t.Errorf("unexpected QuickSummary on nil fields: %q", qs)
	}
	if err := partial.Export(report.FormatText, filepath.Join(t.TempDir(), "nil_safe.txt")); err != nil {
		t.Fatalf("Export text with nil Scan/Stats failed: %v", err)
	}

	// 2. HTML omits empty tables, includes URLs/Endpoints when non-empty, and toText prints >5 TopTargets.
	var top []database.URLROI
	for i := range 7 {
		top = append(top, database.URLROI{
			URL:     fmt.Sprintf("https://app.example.com/item%d", i+1),
			Score:   100 - i,
			Reasons: []string{"signal"},
		})
	}
	full := &report.Report{
		Scan: &database.Scan{ID: 1, Target: "example.com", Type: "wildcard", Status: "completed"},
		Stats: &database.ScanStats{
			Vulnerabilities: map[string]int{"unknown": 2, "high": 1},
		},
		TopTargets: top,
		URLs:       []database.URL{{URL: "https://app.example.com/item1", StatusCode: 200, Title: "Item 1"}},
		Endpoints:  []database.Endpoint{{URL: "https://app.example.com/api", Method: "POST", Source: "katana"}},
	}

	htmlOut := filepath.Join(t.TempDir(), "r.html")
	if err := full.Export(report.FormatHTML, htmlOut); err != nil {
		t.Fatalf("Export HTML: %v", err)
	}
	htmlBytes, err := os.ReadFile(htmlOut)
	if err != nil {
		t.Fatal(err)
	}
	htmlStr := string(htmlBytes)
	if strings.Contains(htmlStr, "<thead><tr><th>Domain</th>") || strings.Contains(htmlStr, "<thead><tr><th>Host</th>") {
		t.Errorf("expected empty subdomains/ports HTML table headers omitted, got:\n%s", htmlStr)
	}
	if !strings.Contains(htmlStr, "https://app.example.com/item1") || !strings.Contains(htmlStr, "https://app.example.com/api") {
		t.Errorf("expected URLs and Endpoints sections in HTML report")
	}

	txtOut := filepath.Join(t.TempDir(), "r.txt")
	if err := full.Export(report.FormatText, txtOut); err != nil {
		t.Fatalf("Export Text: %v", err)
	}
	txtBytes, err := os.ReadFile(txtOut)
	if err != nil {
		t.Fatal(err)
	}
	txtStr := string(txtBytes)
	if !strings.Contains(txtStr, "https://app.example.com/item7") {
		t.Errorf("expected toText to render all 7 TopTargets, got:\n%s", txtStr)
	}
	if !strings.Contains(txtStr, "UNKNOWN: 2") {
		t.Errorf("expected UNKNOWN severity in text report, got:\n%s", txtStr)
	}
}

func TestReport_IncludesJSSecretsAndTLSIssues(t *testing.T) {
	paths.ResetForTest()
	tmpDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tmpDir)
	if err := paths.Init(); err != nil {
		t.Fatalf("paths.Init: %v", err)
	}
	if err := database.Initialize(filepath.Join(tmpDir, "argus.db")); err != nil {
		t.Fatalf("database.Initialize: %v", err)
	}
	t.Cleanup(func() {
		_ = database.Close()
	})

	sc, err := database.CreateScan("example.com", "wildcard", tmpDir, "{}")
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	if err := database.InsertGFMatches(sc.ID, []database.GFMatch{
		{
			URL:      "https://app.example.com/main.js",
			Pattern:  "github-token",
			Status:   "confirmed",
			Evidence: "ghp_...1234",
		},
	}); err != nil {
		t.Fatalf("InsertGFMatches: %v", err)
	}

	if err := database.UpsertHostMetadata(sc.ID, database.HostMetadata{
		Host:         "legacy.example.com",
		BaseURL:      "https://legacy.example.com",
		SSLExpired:   true,
		WeakTLS:      true,
		CORSWildcard: true,
	}); err != nil {
		t.Fatalf("UpsertHostMetadata: %v", err)
	}

	rep, err := report.Generate(sc.ID)
	if err != nil {
		t.Fatalf("report.Generate: %v", err)
	}
	if len(rep.JSSecrets) != 1 || rep.JSSecrets[0].Evidence != "ghp_...1234" {
		t.Fatalf("expected 1 JS secret in report, got %+v", rep.JSSecrets)
	}
	if len(rep.TLSIssues) != 1 || !rep.TLSIssues[0].SSLExpired || !rep.TLSIssues[0].CORSWildcard {
		t.Fatalf("expected 1 TLS/hygiene issue in report, got %+v", rep.TLSIssues)
	}

	formats := []struct {
		fmt  report.ReportFormat
		name string
	}{
		{report.FormatMarkdown, "report.md"},
		{report.FormatHTML, "report.html"},
		{report.FormatText, "report.txt"},
		{report.FormatJSON, "report.json"},
	}
	for _, tc := range formats {
		outPath := filepath.Join(tmpDir, tc.name)
		if expErr := rep.Export(tc.fmt, outPath); expErr != nil {
			t.Fatalf("rep.Export(%s): %v", tc.fmt, expErr)
		}
		data, rErr := os.ReadFile(outPath)
		if rErr != nil {
			t.Fatalf("ReadFile(%s): %v", outPath, rErr)
		}
		body := string(data)
		if !strings.Contains(body, "github-token") || !strings.Contains(body, "legacy.example.com") {
			t.Errorf("Export(%s) missing JS secret or TLS hygiene section: %s", tc.fmt, body)
		}
		if tc.fmt == report.FormatJSON {
			var decoded report.Report
			if uErr := json.Unmarshal(data, &decoded); uErr != nil {
				t.Errorf("JSON report unmarshal failed: %v", uErr)
			} else if len(decoded.JSSecrets) != 1 || len(decoded.TLSIssues) != 1 {
				t.Errorf("JSON report missing JSSecrets/TLSIssues: %+v", decoded)
			}
		}
	}

	mdPath := filepath.Join(tmpDir, "exportscan.md")
	summary, err := report.ExportScan(context.Background(), sc.ID, report.FormatMarkdown, mdPath)
	if err != nil || !strings.Contains(summary, "example.com") {
		t.Errorf("ExportScan(markdown) returned (%q, %v)", summary, err)
	}
	if _, sErr := os.Stat(mdPath); sErr != nil {
		t.Errorf("expected ExportScan output file at %s: %v", mdPath, sErr)
	}
}
