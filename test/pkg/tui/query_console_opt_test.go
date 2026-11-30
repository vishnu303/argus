package tui_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vishnu303/chaathan/pkg/database"
	"github.com/vishnu303/chaathan/pkg/tui"
)

func seedTUITestData(t *testing.T, count int) (int64, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "tui_opt.db")
	if err := database.Initialize(dbPath); err != nil {
		t.Fatalf("database.Initialize failed: %v", err)
	}
	t.Cleanup(func() {
		_ = database.Close()
	})

	scan, err := database.CreateScan("example.com", "wildcard", t.TempDir(), "")
	if err != nil {
		t.Fatalf("CreateScan failed: %v", err)
	}

	longSuffix := strings.Repeat("segment/", 16) + "endpoint"
	longURL := ""
	for i := 0; i < count; i++ {
		dom := fmt.Sprintf("host-%03d.example.com", i)
		if err := database.AddSubdomains(scan.ID, []string{dom}, "subfinder"); err != nil {
			t.Fatalf("AddSubdomains failed: %v", err)
		}
		if err := database.UpdateSubdomainLive(scan.ID, dom, i%2 == 0, "1.2.3.4"); err != nil {
			t.Fatalf("UpdateSubdomainLive failed: %v", err)
		}
		if err := database.AddPorts(scan.ID, []database.Port{{Host: dom, Port: 8000 + i, Protocol: "tcp", Service: "https"}}); err != nil {
			t.Fatalf("AddPorts failed: %v", err)
		}
		uStr := fmt.Sprintf("https://%s/%s?i=%d", dom, longSuffix, i)
		if i == 0 {
			longURL = uStr
		}
		if err := database.AddURL(scan.ID, database.URLRecord{RawURL: uStr, StatusCode: 200, ContentType: "application/json", Title: "API", Tech: `["Go"]`, Source: "katana"}); err != nil {
			t.Fatalf("AddURL failed: %v", err)
		}
		if err := database.AddEndpoints(scan.ID, []database.Endpoint{{URL: uStr, Method: "POST", Source: "katana"}}); err != nil {
			t.Fatalf("AddEndpoints failed: %v", err)
		}
		if err := database.AddVulnerability(scan.ID, database.VulnRecord{Host: dom, URL: uStr, TemplateID: fmt.Sprintf("tpl-%d", i), Name: "Sample Vuln", Severity: "high"}); err != nil {
			t.Fatalf("AddVulnerability failed: %v", err)
		}
	}
	return scan.ID, longURL
}

func TestQueryConsoleCountCacheAndDeepNavAndSort(t *testing.T) {
	_, _ = seedTUITestData(t, 46)

	qc := tui.NewQueryConsoleForTest(func(string) error { return nil })
	if err := qc.LoadScansHistoryForTest(0); err != nil {
		t.Fatalf("LoadScansHistoryForTest: %v", err)
	}
	// LiveOnly defaults to true -> 23 live subdomains out of 46
	qc.SetPageSizeForTest(5)
	if !qc.HasCountCacheForTest(0) {
		t.Fatalf("expected countCache to be populated after render")
	}
	if total := qc.GetFilteredTotalCountForTest(0); total != 23 {
		t.Fatalf("expected 23 live subdomains, got %d", total)
	}

	// 23 items / pageSize 5 = 5 pages (0..4)
	qc.NextPageForTest()
	if qc.GetCurrentPageForTest(0) != 1 || qc.GetPageLenForTest(0) != 5 {
		t.Fatalf("expected page 1 with 5 items, got page=%d len=%d", qc.GetCurrentPageForTest(0), qc.GetPageLenForTest(0))
	}
	firstPage1Dom := qc.GetRowLinkForTest(0, 0)
	if firstPage1Dom != "host-010.example.com" {
		t.Fatalf("expected page 1 row 0 = host-010.example.com, got %q", firstPage1Dom)
	}

	qc.PrevPageForTest()
	if qc.GetCurrentPageForTest(0) != 0 || qc.GetRowLinkForTest(0, 0) != "host-000.example.com" {
		t.Fatalf("expected PrevPage back to page 0 host-000.example.com, got page=%d dom=%q", qc.GetCurrentPageForTest(0), qc.GetRowLinkForTest(0, 0))
	}

	if !qc.HandleUnfocusedRuneForTest('G') {
		t.Fatalf("expected 'G' rune to be handled")
	}
	if qc.GetCurrentPageForTest(0) != 4 || qc.GetPageLenForTest(0) != 3 {
		t.Fatalf("expected 'G' on last page 4 with 3 items, got page=%d len=%d", qc.GetCurrentPageForTest(0), qc.GetPageLenForTest(0))
	}

	// PrevPage backward keyset from jumped last page!
	qc.PrevPageForTest()
	if qc.GetCurrentPageForTest(0) != 3 || qc.GetPageLenForTest(0) != 5 {
		t.Fatalf("expected backward from last page to page 3 len 5, got page=%d len=%d", qc.GetCurrentPageForTest(0), qc.GetPageLenForTest(0))
	}

	qc.JumpPagesForTest(-10)
	if qc.GetCurrentPageForTest(0) != 0 {
		t.Fatalf("expected clamped jump -10 to page 0, got %d", qc.GetCurrentPageForTest(0))
	}
	qc.JumpPagesForTest(2)
	if qc.GetCurrentPageForTest(0) != 2 {
		t.Fatalf("expected jump +2 to page 2, got %d", qc.GetCurrentPageForTest(0))
	}
	qc.GoToPageForTest(99)
	if qc.GetCurrentPageForTest(0) != 4 {
		t.Fatalf("expected GoToPage(99) clamped to 4, got %d", qc.GetCurrentPageForTest(0))
	}
	if !qc.HandleUnfocusedRuneForTest('g') || qc.GetCurrentPageForTest(0) != 0 {
		t.Fatalf("expected 'g' back to page 0")
	}

	// Test sort mode cycling across tabs
	if !qc.HandleUnfocusedRuneForTest('o') || qc.GetSortModeForTest(0) != "live" {
		t.Fatalf("expected 'o' to cycle subdomain sort to 'live', got %q", qc.GetSortModeForTest(0))
	}
	if !qc.HandleUnfocusedRuneForTest('O') || qc.GetSortModeForTest(0) != "" {
		t.Fatalf("expected 'O' to cycle subdomain sort back to '', got %q", qc.GetSortModeForTest(0))
	}

	qc.SwitchTabForTest(1)
	qc.CycleSortModeForTest(1)
	if qc.GetSortModeForTest(1) != "port" {
		t.Fatalf("expected ports sort mode 'port', got %q", qc.GetSortModeForTest(1))
	}
}

func TestQueryConsoleLongURLPreservedAndBulkExport(t *testing.T) {
	_, longURL := seedTUITestData(t, 6)

	var copied string
	qc := tui.NewQueryConsoleForTest(func(s string) error {
		copied = s
		return nil
	})
	if err := qc.LoadScansHistoryForTest(0); err != nil {
		t.Fatalf("LoadScansHistoryForTest: %v", err)
	}

	// Verify URLs (3), Endpoints (4), ROI (5) preserve full >100-char URL despite cell MaxWidth(80)
	for _, tab := range []int{3, 4, 5} {
		qc.SwitchTabForTest(tab)
		gotLink := qc.GetRowLinkForTest(tab, 0)
		if len(gotLink) <= 100 || gotLink != longURL {
			t.Fatalf("tab %d expected untruncated URL len>100 (%q), got len=%d (%q)", tab, longURL, len(gotLink), gotLink)
		}
		qc.CopySelectedForTest()
		if copied != longURL {
			t.Fatalf("tab %d copied URL truncated or wrong: %q", tab, copied)
		}
	}

	// Export filtered links from Ports tab (formatted host:port)
	qc.SwitchTabForTest(1)
	qc.SetFilterForTest("8002")
	exportPath := filepath.Join(t.TempDir(), "nested", "ports_export.txt")
	written, err := qc.ExportFilteredForTest(exportPath)
	if err != nil {
		t.Fatalf("ExportFilteredForTest failed: %v", err)
	}
	if written != 1 {
		t.Fatalf("expected 1 exported port matching '8002', got %d", written)
	}
	rawBytes, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatalf("read exported file: %v", err)
	}
	if strings.TrimSpace(string(rawBytes)) != "host-002.example.com:8002" {
		t.Fatalf("unexpected exported content: %q", string(rawBytes))
	}
}
