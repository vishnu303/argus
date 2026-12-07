package database_test

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/paths"
)

func TestDatabaseOperations(t *testing.T) {
	// NOT t.Parallel
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "test.db")

	// 1. Initialize
	err := database.Initialize(dbPath)
	if err != nil {
		t.Fatalf("failed to initialize database: %v", err)
	}
	defer database.Close()

	// 2. Create Scan
	scan, err := database.CreateScan("testdomain.com", "wildcard", tempDir, `{"test": true}`)
	if err != nil {
		t.Fatalf("failed to create scan: %v", err)
	}
	if scan.Target != "testdomain.com" {
		t.Errorf("expected target testdomain.com, got %q", scan.Target)
	}

	// 3. Update Scan Status
	err = database.UpdateScanStatus(scan.ID, "completed")
	if err != nil {
		t.Errorf("failed to update scan status: %v", err)
	}

	// 4. Add Subdomain
	err = database.AddSubdomains(scan.ID, []string{"sub.testdomain.com"}, "subfinder")
	if err != nil {
		t.Errorf("failed to add subdomain: %v", err)
	}

	// 5. Update Subdomain Live
	err = database.UpdateSubdomainLive(scan.ID, "sub.testdomain.com", true, "192.168.1.1")
	if err != nil {
		t.Errorf("failed to update subdomain live: %v", err)
	}

	// 6. Get Live Subdomains
	liveSubs, err := database.GetLiveSubdomains(scan.ID)
	if err != nil {
		t.Fatalf("failed to get live subdomains: %v", err)
	}
	if len(liveSubs) != 1 {
		t.Fatalf("expected 1 live subdomain, got %d", len(liveSubs))
	}
	if liveSubs[0].Domain != "sub.testdomain.com" || liveSubs[0].IPAddress != "192.168.1.1" {
		t.Errorf("subdomain details mismatch: %+v", liveSubs[0])
	}

	// 7. Add Port
	err = database.AddPorts(scan.ID, []database.Port{{Host: "sub.testdomain.com", Port: 80, Protocol: "tcp", Service: "http"}})
	if err != nil {
		t.Errorf("failed to add port: %v", err)
	}

	// 8. Add URL
	err = database.AddURL(scan.ID, database.URLRecord{RawURL: "http://sub.testdomain.com/index.html", StatusCode: 200, ContentType: "text/html", Title: "Home Page", Tech: `["jquery"]`, Source: "httpx"})
	if err != nil {
		t.Errorf("failed to add URL: %v", err)
	}

	// 9. Add Endpoint
	err = database.AddEndpoints(scan.ID, []database.Endpoint{{URL: "http://sub.testdomain.com/api/v1", Method: "GET", Source: "katana"}})
	if err != nil {
		t.Errorf("failed to add endpoint: %v", err)
	}

	// 10. Add Vulnerability
	err = database.AddVulnerability(scan.ID, database.VulnRecord{Host: "sub.testdomain.com", URL: "http://sub.testdomain.com/index.html", TemplateID: "xss", Name: "Reflected XSS", Severity: "medium", Description: "XSS vulnerability", Matcher: "matcher", Evidence: "evidence"})
	if err != nil {
		t.Errorf("failed to add vulnerability: %v", err)
	}

	// 11. Get Vulnerabilities
	vulns, err := database.GetVulnerabilities(scan.ID)
	if err != nil {
		t.Fatalf("failed to get vulnerabilities: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected 1 vulnerability, got %d", len(vulns))
	}
	if vulns[0].Name != "Reflected XSS" || vulns[0].Severity != "medium" {
		t.Errorf("vulnerability details mismatch: %+v", vulns[0])
	}

	// 12. Upsert Host Metadata
	err = database.UpsertHostMetadata(scan.ID, database.HostMetadata{
		Host:       "sub.testdomain.com",
		SSLExpired: true,
		WeakTLS:    false,
	})
	if err != nil {
		t.Errorf("failed to upsert host metadata: %v", err)
	}

	// 13. Upsert URL Metadata
	err = database.UpsertURLMetadata(scan.ID, database.URLMetadata{
		URL:          "http://sub.testdomain.com/index.html",
		Host:         "sub.testdomain.com",
		LoginSurface: true,
	})
	if err != nil {
		t.Errorf("failed to upsert URL metadata: %v", err)
	}

	// 14. GF Matches
	gfMatches := []database.GFMatch{
		{URL: "http://sub.testdomain.com/js/app.js", Pattern: "sqli"},
		{URL: "http://sub.testdomain.com/js/app.js", Pattern: "xss"},
		{URL: "http://sub.testdomain.com/js/lib.js", Pattern: "rce"},
		{URL: "http://sub.testdomain.com/js/lib.js", Pattern: "rce"}, // Duplicate to check INSERT OR IGNORE
	}
	err = database.InsertGFMatches(scan.ID, gfMatches)
	if err != nil {
		t.Errorf("failed to insert gf matches: %v", err)
	}

	fetchedGF, err := database.GetGFMatchesByScan(scan.ID)
	if err != nil {
		t.Fatalf("failed to get gf matches: %v", err)
	}

	if len(fetchedGF) != 2 {
		t.Errorf("expected 2 URLs with gf matches, got %d", len(fetchedGF))
	}

	appMatches := fetchedGF["http://sub.testdomain.com/js/app.js"]
	if len(appMatches) != 2 {
		t.Errorf("expected 2 pattern matches for app.js, got %d: %v", len(appMatches), appMatches)
	}

	libMatches := fetchedGF["http://sub.testdomain.com/js/lib.js"]
	if len(libMatches) != 1 {
		t.Errorf("expected 1 pattern match for lib.js (deduplicated), got %d: %v", len(libMatches), libMatches)
	}
}

func TestNullStringMetadataReads(t *testing.T) {
	// NOT t.Parallel
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "test_nulls.db")

	err := database.Initialize(dbPath)
	if err != nil {
		t.Fatalf("failed to initialize database: %v", err)
	}
	defer database.Close()

	scanID := int64(12345)
	hosts := []string{"target-null.com"}
	err = database.MarkHostsJSSecrets(scanID, hosts)
	if err != nil {
		t.Fatalf("failed to insert partial host metadata: %v", err)
	}

	metas, err := database.GetHostMetadata(scanID)
	if err != nil {
		t.Fatalf("failed to get host metadata with nulls: %v", err)
	}
	if len(metas) != 1 {
		t.Fatalf("expected 1 host metadata record, got %d", len(metas))
	}
	if metas[0].Host != "target-null.com" {
		t.Errorf("expected host 'target-null.com', got %q", metas[0].Host)
	}
	if metas[0].BaseURL != "" {
		t.Errorf("expected empty BaseURL for NULL value, got %q", metas[0].BaseURL)
	}
	if metas[0].HeadersJSON != "" {
		t.Errorf("expected empty HeadersJSON for NULL value, got %q", metas[0].HeadersJSON)
	}

	err = database.InsertRawURLMetadataForTest(scanID, "http://target-null.com/path", "target-null.com")
	if err != nil {
		t.Fatalf("failed to insert partial url metadata: %v", err)
	}

	urlMetas, err := database.GetURLMetadata(scanID)
	if err != nil {
		t.Fatalf("failed to get url metadata with nulls: %v", err)
	}
	if len(urlMetas) != 1 {
		t.Fatalf("expected 1 url metadata record, got %d", len(urlMetas))
	}
	if urlMetas[0].HeadersJSON != "" {
		t.Errorf("expected empty HeadersJSON for NULL value, got %q", urlMetas[0].HeadersJSON)
	}
}

func TestNilDBGuard(t *testing.T) {
	database.Close()
	oldDB := database.DB
	database.DB = nil
	defer func() {
		database.DB = oldDB
	}()

	_, err := database.CreateScan("test.com", "wildcard", "", "")
	if err != database.ErrDBNotInitialized {
		t.Errorf("expected ErrDBNotInitialized, got %v", err)
	}
}

func TestInsertGFMatches_StatusUpgradeAndRelativeEndpoints(t *testing.T) {
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "phase4_reg.db")
	if err := database.Initialize(dbPath); err != nil {
		t.Fatalf("database.Initialize: %v", err)
	}
	defer database.Close()

	scan, err := database.CreateScan("example.com", "wildcard", tempDir, "{}")
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	// 1. gf_matches status upgrade ("unverified" -> "confirmed", sticky).
	if err := database.InsertGFMatches(scan.ID, []database.GFMatch{
		{URL: "https://example.com/app.js", Pattern: "aws-keys", Status: "unverified"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.InsertGFMatches(scan.ID, []database.GFMatch{
		{URL: "https://example.com/app.js", Pattern: "aws-keys", Status: "confirmed"},
	}); err != nil {
		t.Fatal(err)
	}
	// Re-inserting unverified must NOT downgrade confirmed.
	if err := database.InsertGFMatches(scan.ID, []database.GFMatch{
		{URL: "https://example.com/app.js", Pattern: "aws-keys", Status: "unverified"},
	}); err != nil {
		t.Fatal(err)
	}
	matches, err := database.GetGFMatchesByScan(scan.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := matches["https://example.com/app.js"]
	if len(got) != 1 || got[0].Status != "confirmed" {
		t.Fatalf("expected upgraded sticky status 'confirmed', got %+v", got)
	}

	// 2. Relative endpoint path "api/v1/users" must NOT treat "api" as Host.
	if err := database.AddEndpoints(scan.ID, []database.Endpoint{
		{URL: "api/v1/users", Method: "GET", Source: "jsluice"},
		{URL: "https://sub.example.com/v1/items", Method: "POST", Source: "katana"},
	}); err != nil {
		t.Fatal(err)
	}
	eps, err := database.GetEndpoints(scan.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, ep := range eps {
		if ep.URL == "api/v1/users" && ep.Host != "" {
			t.Errorf("expected empty Host for relative path 'api/v1/users', got %q", ep.Host)
		}
		if ep.URL == "https://sub.example.com/v1/items" && ep.Host != "sub.example.com" {
			t.Errorf("expected 'sub.example.com', got %q", ep.Host)
		}
	}

	// 3. URL upsert preserves source dedup without LIKE wildcard issues and upgrades NULL/0 fields.
	if err := database.AddURL(scan.ID, database.URLRecord{
		RawURL: "https://sub.example.com/u",
		Source: "httpx_tech",
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.AddURL(scan.ID, database.URLRecord{
		RawURL:      "https://sub.example.com/u",
		StatusCode:  200,
		ContentType: "application/json",
		Title:       "API",
		Tech:        `["Go"]`,
		Source:      "httpx",
	}); err != nil {
		t.Fatal(err)
	}
	urls, err := database.GetURLs(scan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) != 1 || urls[0].StatusCode != 200 || urls[0].Source != "httpx_tech,httpx" {
		t.Fatalf("unexpected merged URL record: %+v", urls)
	}
}

func TestUpdateScanStatusRunningClearsCompletedAt(t *testing.T) {
	tempDir := t.TempDir()
	if err := database.Initialize(filepath.Join(tempDir, "status.db")); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer database.Close()

	s, err := database.CreateScan("example.com", "wildcard", tempDir, `{}`)
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if err := database.UpdateScanStatus(s.ID, database.StatusCancelled); err != nil {
		t.Fatalf("UpdateScanStatus cancelled: %v", err)
	}
	got, err := database.GetScan(s.ID)
	if err != nil {
		t.Fatalf("GetScan: %v", err)
	}
	if got.CompletedAt == nil {
		t.Fatal("expected CompletedAt to be set after cancellation")
	}

	if err := database.UpdateScanStatus(s.ID, database.StatusRunning); err != nil {
		t.Fatalf("UpdateScanStatus running: %v", err)
	}
	resumed, err := database.GetScan(s.ID)
	if err != nil {
		t.Fatalf("GetScan resumed: %v", err)
	}
	if resumed.Status != database.StatusRunning || resumed.CompletedAt != nil {
		t.Errorf("expected Status=running and CompletedAt=nil on resume, got status=%q completedAt=%v", resumed.Status, resumed.CompletedAt)
	}
}

func TestPhase4_DatabaseAndROIAccuracy(t *testing.T) {
	// 1. Bracketed IPv6 without port normalizes consistently with URL Hostname().
	if got := database.NormalizeHostKey("[2001:db8::1]"); got != "2001:db8::1" {
		t.Errorf("NormalizeHostKey([2001:db8::1]) = %q, want 2001:db8::1", got)
	}
	if got := database.NormalizeHostKey("[2001:db8::1]:8443"); got != "2001:db8::1" {
		t.Errorf("NormalizeHostKey([2001:db8::1]:8443) = %q, want 2001:db8::1", got)
	}

	tempDir := t.TempDir()
	if err := database.Initialize(filepath.Join(tempDir, "phase4_roi.db")); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer database.Close()

	scan1, err := database.CreateScan("example.com", "wildcard", tempDir, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	scan2, err := database.CreateScan("other.com", "wildcard", tempDir, `{}`)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Duplicate vulns via AddVulnerabilitiesBatch should count only newly inserted rows,
	// and GetVulnerabilities orders case-insensitively with id tie-breaker & nullable template_id.
	inserted, err := database.AddVulnerabilitiesBatch(scan1.ID, []database.Vulnerability{
		{Host: "[2001:db8::1]", URL: "https://app.example.com/a", TemplateID: "t-low", Name: "Low", Severity: " LOW "},
		{Host: "app.example.com", URL: "https://app.example.com/b", TemplateID: "t-high", Name: "High", Severity: "High"},
		{Host: "app.example.com", URL: "https://app.example.com/b", TemplateID: "t-high", Name: "High", Severity: "High"}, // dup
	})
	if err != nil {
		t.Fatalf("AddVulnerabilitiesBatch: %v", err)
	}
	if inserted != 2 {
		t.Errorf("AddVulnerabilitiesBatch duplicate count = %d, want 2", inserted)
	}
	if _, err := database.DB.Exec(
		`INSERT INTO vulnerabilities (scan_id, host, norm_host, url, template_id, name, severity) VALUES (?, ?, ?, ?, NULL, ?, ?)`,
		scan1.ID, "app.example.com", "app.example.com", "https://app.example.com/u", "Unknown", "unknown",
	); err != nil {
		t.Fatalf("insert null template_id vuln: %v", err)
	}
	vulns, err := database.GetVulnerabilities(scan1.ID)
	if err != nil {
		t.Fatalf("GetVulnerabilities: %v", err)
	}
	if len(vulns) != 3 || !strings.EqualFold(strings.TrimSpace(vulns[0].Severity), "high") || vulns[2].Severity != "unknown" {
		t.Errorf("unexpected GetVulnerabilities ordering/null scan: %+v", vulns)
	}

	// 3. Nullable source columns on urls, subdomains, endpoints must scan cleanly.
	if _, err := database.DB.Exec(`INSERT INTO subdomains (scan_id, domain, source) VALUES (?, 'app.example.com', NULL)`, scan1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.DB.Exec(`INSERT INTO endpoints (scan_id, url, host, method, source) VALUES (?, 'https://app.example.com/ep', 'app.example.com', 'GET', NULL)`, scan1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.DB.Exec(`INSERT INTO urls (scan_id, url, host, status_code, source) VALUES (?, 'https://app.example.com/empty?', 'app.example.com', 200, NULL)`, scan1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.DB.Exec(`INSERT INTO urls (scan_id, url, host, status_code, source) VALUES (?, 'https://app.example.com/clean', 'app.example.com', 200, 'httpx')`, scan1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.DB.Exec(`INSERT INTO urls (scan_id, url, host, status_code, source) VALUES (?, 'https://other.com/only2', 'other.com', 200, 'httpx')`, scan2.ID); err != nil {
		t.Fatal(err)
	}

	if subs, err := database.GetSubdomains(scan1.ID); err != nil || len(subs) != 1 {
		t.Fatalf("GetSubdomains with NULL source: subs=%+v err=%v", subs, err)
	}
	if eps, err := database.GetEndpoints(scan1.ID); err != nil || len(eps) != 1 {
		t.Fatalf("GetEndpoints with NULL source: eps=%+v err=%v", eps, err)
	}
	if urls, err := database.GetURLs(scan1.ID); err != nil || len(urls) != 2 {
		t.Fatalf("GetURLs with NULL source: urls=%+v err=%v", urls, err)
	}

	// 4. Empty '?' URL must not be flagged parameterized, invalid GF matches must be ignored,
	// normalized GF URL keys must match, and host CSP must not mask missing per-URL CSP.
	if err := database.UpsertHostMetadata(scan1.ID, database.HostMetadata{Host: "app.example.com", HasCSP: true}); err != nil {
		t.Fatal(err)
	}
	if err := database.UpsertURLMetadata(scan1.ID, database.URLMetadata{URL: "https://app.example.com/clean", Host: "app.example.com", HasCSP: false}); err != nil {
		t.Fatal(err)
	}
	if err := database.InsertGFMatches(scan1.ID, []database.GFMatch{
		{URL: "https://app.example.com/empty?", Pattern: "sqli", Status: "invalid"},
		{URL: "https://APP.EXAMPLE.COM/clean/", Pattern: "xss", Status: "confirmed"},
	}); err != nil {
		t.Fatal(err)
	}

	ranked, err := database.GetRankedURLs(scan1.ID, 10)
	if err != nil {
		t.Fatalf("GetRankedURLs: %v", err)
	}
	var emptyROI, cleanROI *database.URLROI
	for i := range ranked {
		if ranked[i].URL == "https://app.example.com/empty?" {
			emptyROI = &ranked[i]
		}
		if ranked[i].URL == "https://app.example.com/clean" {
			cleanROI = &ranked[i]
		}
	}
	if emptyROI == nil || cleanROI == nil {
		t.Fatalf("missing expected URLs in ranked output: %+v", ranked)
	}
	if emptyROI.IsParameterized {
		t.Errorf("URL with trailing '?' and zero key=val params must not set IsParameterized")
	}
	if len(emptyROI.AttackSurfaces) != 0 {
		t.Errorf("invalid GF match must not produce attack surface on empty?, got %v", emptyROI.AttackSurfaces)
	}
	if !strings.Contains(strings.Join(cleanROI.Reasons, " | "), "missing CSP") {
		t.Errorf("expected per-URL HasCSP=false to report missing CSP despite host CSP, reasons=%v", cleanROI.Reasons)
	}
	if !strings.Contains(strings.Join(cleanROI.Reasons, " | "), "gf matched: XSS pattern") {
		t.Errorf("expected normalized GF URL match on /clean, reasons=%v", cleanROI.Reasons)
	}

	// 5. Cancelled QueryROIPageWithOpts must not leave _tui_roi_meta pointing at incomplete _tui_roi,
	// and SortMode="default" should honor keyset cursors; scan2 ROI must not include scan1 rows.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, _ = database.QueryROIPageWithOpts(cancelledCtx, scan1.ID, database.PageQueryOptions{Limit: 10, KnownTotal: -1})

	var cp database.PageCursorPair
	roiScan1, total1, err := database.QueryROIPageWithOpts(context.Background(), scan1.ID, database.PageQueryOptions{
		SortMode:      " default ",
		Limit:         1,
		KnownTotal:    -1,
		ResultCursors: &cp,
	})
	if err != nil || total1 != 2 || len(roiScan1) != 1 || cp.Last == nil {
		t.Fatalf("QueryROIPageWithOpts scan1 after cancel: total=%d len=%d cp=%+v err=%v", total1, len(roiScan1), cp, err)
	}
	roiScan1Page2, _, err := database.QueryROIPageWithOpts(context.Background(), scan1.ID, database.PageQueryOptions{
		SortMode:   " default ",
		Limit:      1,
		KnownTotal: total1,
		Cursor:     cp.Last,
	})
	if err != nil || len(roiScan1Page2) != 1 || roiScan1Page2[0].URL == roiScan1[0].URL {
		t.Fatalf("expected second page via cursor for SortMode=' default ', got page2=%+v err=%v", roiScan1Page2, err)
	}
	roiScan2, total2, err := database.QueryROIPageWithOpts(context.Background(), scan2.ID, database.PageQueryOptions{Limit: 10, KnownTotal: -1})
	if err != nil || total2 != 1 || len(roiScan2) != 1 || roiScan2[0].URL != "https://other.com/only2" {
		t.Fatalf("QueryROIPageWithOpts scan2 isolation failed: total=%d rows=%+v err=%v", total2, roiScan2, err)
	}
}

func TestStreamVulnerabilities_GroupedOrderAndPurgeOldScansWithIDs(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "grouped_purge.db")
	if err := database.Initialize(dbPath); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}
	defer database.Close()

	s, err := database.CreateScan("grouped.example.com", "wildcard", "", "{}")
	if err != nil {
		t.Fatal(err)
	}
	for idx, sev := range []string{"low", "", "critical", "info", "low", "custom_sev", "high", ""} {
		if err := database.AddVulnerability(s.ID, database.VulnRecord{
			Host:       "grouped.example.com",
			TemplateID: fmt.Sprintf("tmpl-%d-%s", idx, sev),
			Name:       "Vuln " + sev,
			Severity:   sev,
		}); err != nil {
			t.Fatal(err)
		}
	}

	var seen []string
	err = database.StreamVulnerabilities(context.Background(), s.ID, database.PageQueryOptions{SortMode: "grouped"}, func(v database.Vulnerability) error {
		sev := strings.TrimSpace(v.Severity)
		if sev == "" {
			sev = "unknown"
		}
		seen = append(seen, sev)
		return nil
	})
	if err != nil {
		t.Fatalf("StreamVulnerabilities grouped error: %v", err)
	}
	wantOrder := []string{"critical", "high", "low", "low", "info", "custom_sev", "unknown", "unknown"}
	if len(seen) != len(wantOrder) {
		t.Fatalf("len(seen)=%d, want %d (%v)", len(seen), len(wantOrder), seen)
	}
	for i := range wantOrder {
		if seen[i] != wantOrder[i] {
			t.Errorf("grouped[%d] = %q, want %q (all=%v)", i, seen[i], wantOrder[i], seen)
		}
	}

	// PurgeOldScansWithIDs deletes backdated scans and returns their IDs.
	sOld, err := database.CreateScan("old-purge.example.com", "wildcard", "", "{}")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.DB.Exec("UPDATE scans SET started_at = datetime('now', '-10 days') WHERE id = ?", sOld.ID); err != nil {
		t.Fatal(err)
	}
	deletedIDs, err := database.PurgeOldScansWithIDs(5)
	if err != nil {
		t.Fatalf("PurgeOldScansWithIDs error: %v", err)
	}
	if len(deletedIDs) != 1 || deletedIDs[0] != sOld.ID {
		t.Errorf("PurgeOldScansWithIDs = %v, want [%d]", deletedIDs, sOld.ID)
	}
	if _, err := database.GetScan(sOld.ID); err == nil {
		t.Errorf("expected scan %d deleted from DB", sOld.ID)
	}
}

func initScanTestDB(t *testing.T) int64 {
	t.Helper()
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
	return sc.ID
}

func TestInsertGFMatches_MergesDistinctEvidence(t *testing.T) {
	scanID := initScanTestDB(t)

	err := database.InsertGFMatches(scanID, []database.GFMatch{
		{
			URL:      "https://app.example.com/app.js",
			Pattern:  "aws-access-key",
			Status:   "unverified",
			Evidence: "AKIA...1111",
		},
		{
			URL:      "https://app.example.com/app.js",
			Pattern:  "aws-access-key",
			Status:   "confirmed",
			Evidence: "AKIA...2222",
		},
		{
			URL:      "https://app.example.com/app.js",
			Pattern:  "aws-access-key",
			Status:   "unverified",
			Evidence: "AKIA...1111",
		},
	})
	if err != nil {
		t.Fatalf("InsertGFMatches: %v", err)
	}

	byURL, err := database.GetGFMatchesByScan(scanID)
	if err != nil {
		t.Fatalf("GetGFMatchesByScan: %v", err)
	}
	matches := byURL["https://app.example.com/app.js"]
	if len(matches) != 1 {
		t.Fatalf("expected 1 consolidated gf match row, got %d", len(matches))
	}
	if matches[0].Status != "confirmed" {
		t.Errorf("expected status escalation to confirmed, got %q", matches[0].Status)
	}
	if !strings.Contains(matches[0].Evidence, "AKIA...1111") || !strings.Contains(matches[0].Evidence, "AKIA...2222") {
		t.Errorf("expected both unique evidence snippets preserved, got %q", matches[0].Evidence)
	}
	if strings.Count(matches[0].Evidence, "AKIA...1111") != 1 {
		t.Errorf("expected duplicate evidence snippet to appear once, got %q", matches[0].Evidence)
	}
}

func TestUpdateSubdomainsIPBulkAndLiveWithIPs(t *testing.T) {
	scanID := initScanTestDB(t)

	if err := database.AddSubdomains(scanID, []string{"api.example.com", "cdn.example.com"}, "subfinder"); err != nil {
		t.Fatalf("AddSubdomains: %v", err)
	}

	if err := database.UpdateSubdomainsIPBulk(scanID, map[string]string{
		"api.example.com": "1.2.3.4",
		"cdn.example.com": "5.6.7.8",
	}); err != nil {
		t.Fatalf("UpdateSubdomainsIPBulk: %v", err)
	}

	subs, err := database.GetSubdomains(scanID)
	if err != nil {
		t.Fatalf("GetSubdomains: %v", err)
	}
	byDomain := make(map[string]database.Subdomain)
	for _, s := range subs {
		byDomain[s.Domain] = s
	}
	if byDomain["api.example.com"].IPAddress != "1.2.3.4" || byDomain["api.example.com"].IsLive {
		t.Errorf("expected non-live subdomain with IP 1.2.3.4, got %+v", byDomain["api.example.com"])
	}

	if err := database.UpdateSubdomainsLiveWithIPsBulk(scanID, map[string]string{
		"api.example.com": "9.9.9.9",
	}); err != nil {
		t.Fatalf("UpdateSubdomainsLiveWithIPsBulk: %v", err)
	}

	subs, err = database.GetSubdomains(scanID)
	if err != nil {
		t.Fatalf("GetSubdomains after live update: %v", err)
	}
	for _, s := range subs {
		if s.Domain == "api.example.com" {
			if !s.IsLive || s.IPAddress != "9.9.9.9" {
				t.Errorf("expected api.example.com live with IP 9.9.9.9, got %+v", s)
			}
		}
		if s.Domain == "cdn.example.com" && s.IsLive {
			t.Errorf("expected cdn.example.com to remain non-live, got %+v", s)
		}
	}
}

func TestGetRankedURLs_HttpxURLCheckROIBonus(t *testing.T) {
	scanID := initScanTestDB(t)

	if _, err := database.AddURLsBatch(scanID, []database.URLRecord{
		{
			RawURL:     "https://app.example.com/item",
			StatusCode: 200,
			Source:     "waybackurls",
		},
		{
			RawURL:     "https://app.example.com/item-live",
			StatusCode: 200,
			Source:     "waybackurls,httpx-url-check",
		},
	}); err != nil {
		t.Fatalf("AddURLsBatch: %v", err)
	}

	ranked, err := database.GetRankedURLs(scanID, 10)
	if err != nil {
		t.Fatalf("GetRankedURLs: %v", err)
	}
	if len(ranked) != 2 {
		t.Fatalf("expected 2 ranked URLs, got %d", len(ranked))
	}

	var waybackScore, liveCheckScore int
	var liveReasons []string
	for _, r := range ranked {
		switch r.URL {
		case "https://app.example.com/item":
			waybackScore = r.Score
		case "https://app.example.com/item-live":
			liveCheckScore = r.Score
			liveReasons = r.Reasons
		}
	}
	if liveCheckScore <= waybackScore {
		t.Errorf("expected waybackurls+httpx-url-check URL score (%d) > waybackurls-only score (%d)", liveCheckScore, waybackScore)
	}
	if !slices.ContainsFunc(liveReasons, func(r string) bool {
		return strings.Contains(r, "historical URL confirmed live by httpx")
	}) {
		t.Errorf("expected 'historical URL confirmed live by httpx' in ROI reasons, got %v", liveReasons)
	}
}
