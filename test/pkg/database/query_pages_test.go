package database_test

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/vishnu303/argus/pkg/database"
)

func setupQueryPagesTestDB(t *testing.T) (int64, func()) {
	t.Helper()
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "query_pages.db")
	if err := database.Initialize(dbPath); err != nil {
		t.Fatalf("failed to initialize db: %v", err)
	}
	scan, err := database.CreateScan("example.com", "wildcard", tempDir, "{}")
	if err != nil {
		_ = database.Close()
		t.Fatalf("failed to create scan: %v", err)
	}
	return scan.ID, func() { _ = database.Close() }
}

func TestQueryPagesAllTabsAndSpecialFilters(t *testing.T) {
	scanID, cleanup := setupQueryPagesTestDB(t)
	defer cleanup()

	// Seed subdomains (live with multiple IPs, dead, and underscore/percent chars for LIKE escaping).
	if err := database.AddSubdomains(scanID, []string{
		"alpha.example.com",
		"beta_admin.example.com",
		"dead.example.com",
		"gamma%20.example.com",
	}, "subfinder"); err != nil {
		t.Fatalf("AddSubdomains failed: %v", err)
	}
	if err := database.UpdateSubdomainLive(scanID, "alpha.example.com", true, "10.0.0.1, 10.0.0.2"); err != nil {
		t.Fatalf("UpdateSubdomainLive alpha failed: %v", err)
	}
	if err := database.UpdateSubdomainLive(scanID, "beta_admin.example.com", true, "10.0.0.3"); err != nil {
		t.Fatalf("UpdateSubdomainLive beta failed: %v", err)
	}

	// Seed ports (by domain, by secondary IP, and by dead host).
	if err := database.AddPorts(scanID, []database.Port{
		{Host: "alpha.example.com", Port: 443, Protocol: "tcp", Service: "https"},
		{Host: "10.0.0.2", Port: 8443, Protocol: "tcp", Service: "https"},
		{Host: "dead.example.com", Port: 80, Protocol: "tcp", Service: "http"},
	}); err != nil {
		t.Fatalf("AddPorts failed: %v", err)
	}

	// Seed URLs (live 200, live 403, dead status 0).
	if _, err := database.AddURLsBatch(scanID, []database.URLRecord{
		{RawURL: "https://alpha.example.com/login?user_id=1", StatusCode: 200, Title: "Login", Tech: `["Go"]`, Source: "katana"},
		{RawURL: "https://http-only.example.com/admin", StatusCode: 403, Title: "Forbidden", Tech: `["Nginx"]`, Source: "httpx"},
		{RawURL: "https://dead.example.com/old", StatusCode: 0, Title: "", Tech: `[]`, Source: "waybackurls"},
	}); err != nil {
		t.Fatalf("AddURLsBatch failed: %v", err)
	}

	// Seed endpoints (on live domain, HTTP-live domain, and dead domain).
	if err := database.AddEndpoints(scanID, []database.Endpoint{
		{URL: "https://alpha.example.com/api/v1/users", Method: "GET", Source: "katana"},
		{URL: "https://http-only.example.com/api/v2/admin", Method: "POST", Source: "jsluice"},
		{URL: "https://dead.example.com/api/dead", Method: "GET", Source: "waybackurls"},
	}); err != nil {
		t.Fatalf("AddEndpoints failed: %v", err)
	}

	// Seed vulnerabilities (URL-style host with port on live host, info on dead host).
	if err := database.AddVulnerability(scanID, database.VulnRecord{Host: "https://alpha.example.com:443", URL: "https://alpha.example.com/login?user_id=1", TemplateID: "sqli-check", Name: "SQL Injection", Severity: "critical", Description: "desc", Matcher: "matcher", Evidence: "ev"}); err != nil {
		t.Fatalf("AddVulnerability critical failed: %v", err)
	}
	if err := database.AddVulnerability(scanID, database.VulnRecord{Host: "dead.example.com", URL: "https://dead.example.com/old", TemplateID: "old-info", Name: "Old Info", Severity: "info", Description: "desc", Matcher: "matcher", Evidence: "ev"}); err != nil {
		t.Fatalf("AddVulnerability info failed: %v", err)
	}

	// 1. Subdomains: liveOnly=true -> 2 items; liveOnly=false -> 4 items; LIKE escapes '_' and '%'.
	subs, total, err := database.QuerySubdomainsPage(scanID, true, "", 1, 1)
	if err != nil || total != 2 || len(subs) != 1 || subs[0].Domain != "beta_admin.example.com" {
		t.Fatalf("QuerySubdomainsPage live page 2 failed: subs=%+v total=%d err=%v", subs, total, err)
	}
	subsAll, totalAll, err := database.QuerySubdomainsPage(scanID, false, "%20", 10, 0)
	if err != nil || totalAll != 1 || len(subsAll) != 1 || subsAll[0].Domain != "gamma%20.example.com" {
		t.Fatalf("QuerySubdomainsPage literal %% filter failed: subs=%+v total=%d err=%v", subsAll, totalAll, err)
	}
	subsUnder, totalUnder, err := database.QuerySubdomainsPage(scanID, false, "beta_admin", 10, 0)
	if err != nil || totalUnder != 1 || len(subsUnder) != 1 || subsUnder[0].Domain != "beta_admin.example.com" {
		t.Fatalf("QuerySubdomainsPage literal _ filter failed: subs=%+v total=%d err=%v", subsUnder, totalUnder, err)
	}

	// 2. Ports: liveOnly includes comma-split IP 10.0.0.2 and alpha.example.com (2 total).
	portsLive, portsLiveTotal, err := database.QueryPortsPage(scanID, true, "", 10, 0)
	if err != nil || portsLiveTotal != 2 || len(portsLive) != 2 {
		t.Fatalf("QueryPortsPage live failed: ports=%+v total=%d err=%v", portsLive, portsLiveTotal, err)
	}
	_, portsAllTotal, err := database.QueryPortsPage(scanID, false, "", 10, 0)
	if err != nil || portsAllTotal != 3 {
		t.Fatalf("QueryPortsPage all failed: total=%d err=%v", portsAllTotal, err)
	}

	// 3. Vulnerabilities: liveOnly normalizes https://alpha.example.com:443 -> matches live host.
	vulnsLive, vulnsLiveTotal, err := database.QueryVulnerabilitiesPage(scanID, true, "critical", "", 10, 0)
	if err != nil || vulnsLiveTotal != 1 || len(vulnsLive) != 1 || vulnsLive[0].TemplateID != "sqli-check" {
		t.Fatalf("QueryVulnerabilitiesPage live failed: vulns=%+v total=%d err=%v", vulnsLive, vulnsLiveTotal, err)
	}
	vulnsAll, vulnsAllTotal, err := database.QueryVulnerabilitiesPage(scanID, false, "", "", 10, 0)
	if err != nil || vulnsAllTotal != 2 || len(vulnsAll) != 2 || vulnsAll[0].Severity != "critical" {
		t.Fatalf("QueryVulnerabilitiesPage all failed: vulns=%+v total=%d err=%v", vulnsAll, vulnsAllTotal, err)
	}

	// 4. URLs: liveOnly excludes status_code == 0.
	urlsLive, urlsLiveTotal, err := database.QueryURLsPage(scanID, true, "", 10, 0)
	if err != nil || urlsLiveTotal != 2 || len(urlsLive) != 2 {
		t.Fatalf("QueryURLsPage live failed: urls=%+v total=%d err=%v", urlsLive, urlsLiveTotal, err)
	}
	_, urlsAllTotal, err := database.QueryURLsPage(scanID, false, "", 10, 0)
	if err != nil || urlsAllTotal != 3 {
		t.Fatalf("QueryURLsPage all failed: total=%d err=%v", urlsAllTotal, err)
	}

	// 5. Endpoints: liveOnly includes both DNS-live alpha and HTTP-live http-only.
	epsLive, epsLiveTotal, err := database.QueryEndpointsPage(scanID, true, "", 10, 0)
	if err != nil || epsLiveTotal != 2 || len(epsLive) != 2 {
		t.Fatalf("QueryEndpointsPage live failed: eps=%+v total=%d err=%v", epsLive, epsLiveTotal, err)
	}

	// 6. Auto cache invalidation when a new subdomain becomes live mid-session.
	if err := database.UpdateSubdomainLive(scanID, "dead.example.com", true, "10.0.0.99"); err != nil {
		t.Fatalf("UpdateSubdomainLive dead failed: %v", err)
	}
	_, portsAfterUpdate, err := database.QueryPortsPage(scanID, true, "", 10, 0)
	if err != nil || portsAfterUpdate != 3 {
		t.Fatalf("expected live ports count to auto-refresh to 3, got %d (err=%v)", portsAfterUpdate, err)
	}
}

func TestQueryROIPageMatchesGetRankedURLs(t *testing.T) {
	scanID, cleanup := setupQueryPagesTestDB(t)
	defer cleanup()

	if err := database.AddSubdomains(scanID, []string{"app.example.com", "auth.example.com"}, "subfinder"); err != nil {
		t.Fatalf("AddSubdomains failed: %v", err)
	}
	if err := database.UpdateSubdomainsLiveBulk(scanID, []string{"app.example.com", "auth.example.com"}); err != nil {
		t.Fatalf("UpdateSubdomainsLiveBulk failed: %v", err)
	}
	if _, err := database.AddURLsBatch(scanID, []database.URLRecord{
		{RawURL: "https://app.example.com/v1?id=1", StatusCode: 200, ContentType: "application/json", Title: "API", Tech: `["Go"]`, Source: "katana,httpx"},
		{RawURL: "https://app.example.com/v2?token=abc", StatusCode: 200, ContentType: "text/html", Title: "V2", Tech: `["Go"]`, Source: "katana"},
		{RawURL: "https://app.example.com/v3", StatusCode: 200, Title: "V3", Source: "httpx"},
		{RawURL: "https://app.example.com/v4", StatusCode: 200, Title: "V4", Source: "httpx"},
		{RawURL: "https://auth.example.com/login", StatusCode: 200, Title: "Login", Source: "katana"},
		{RawURL: "https://app.example.com/dead", StatusCode: 0, Title: "", Source: "waybackurls"},
	}); err != nil {
		t.Fatalf("AddURLsBatch failed: %v", err)
	}
	if err := database.AddEndpoints(scanID, []database.Endpoint{
		{URL: "https://app.example.com/api/admin", Method: "POST", Source: "ffuf"},
	}); err != nil {
		t.Fatalf("AddEndpoints failed: %v", err)
	}
	if err := database.UpsertHostMetadata(scanID, database.HostMetadata{
		Host:         "auth.example.com",
		LoginSurface: true,
		HasCSP:       false,
	}); err != nil {
		t.Fatalf("UpsertHostMetadata failed: %v", err)
	}

	wantAll, err := database.GetRankedURLs(scanID, 0)
	if err != nil {
		t.Fatalf("GetRankedURLs failed: %v", err)
	}
	gotAll, total, err := database.QueryROIPage(scanID, false, "", 100, 0)
	if err != nil {
		t.Fatalf("QueryROIPage failed: %v", err)
	}
	if total != len(wantAll) || len(gotAll) != len(wantAll) {
		t.Fatalf("length mismatch: got total=%d len=%d, want %d", total, len(gotAll), len(wantAll))
	}
	for i := range wantAll {
		if gotAll[i].URL != wantAll[i].URL ||
			gotAll[i].Score != wantAll[i].Score ||
			gotAll[i].NormalizedScore != wantAll[i].NormalizedScore ||
			gotAll[i].Confidence != wantAll[i].Confidence ||
			!reflect.DeepEqual(gotAll[i].AttackSurfaces, wantAll[i].AttackSurfaces) ||
			!reflect.DeepEqual(gotAll[i].Reasons, wantAll[i].Reasons) {
			t.Errorf("ROI row %d mismatch:\n got=%+v\nwant=%+v", i, gotAll[i], wantAll[i])
		}
	}

	// Verify liveOnly excludes status_code=0 URL and pagination works.
	gotLive, liveTotal, err := database.QueryROIPage(scanID, true, "", 2, 2)
	if err != nil {
		t.Fatalf("QueryROIPage live failed: %v", err)
	}
	if liveTotal != 5 || len(gotLive) != 2 {
		t.Fatalf("expected liveTotal=5 and len=2, got liveTotal=%d len=%d", liveTotal, len(gotLive))
	}
}

func TestBuildVulnsSpec_CommaSeverityAndJsluiceROI(t *testing.T) {
	scanID, cleanup := setupQueryPagesTestDB(t)
	defer cleanup()

	if err := database.AddSubdomains(scanID, []string{"api.example.com"}, "subfinder"); err != nil {
		t.Fatal(err)
	}
	if err := database.UpdateSubdomainsLiveBulk(scanID, []string{"api.example.com"}); err != nil {
		t.Fatal(err)
	}
	for _, sev := range []string{"critical", "high", "low"} {
		if err := database.AddVulnerability(scanID, database.VulnRecord{
			Host:       "api.example.com",
			URL:        "https://api.example.com/" + sev,
			TemplateID: "tpl-" + sev,
			Name:       "Bug " + sev,
			Severity:   sev,
		}); err != nil {
			t.Fatal(err)
		}
	}

	got, total, err := database.QueryVulnerabilitiesPage(scanID, true, "critical, high", "", 20, 0)
	if err != nil {
		t.Fatalf("QueryVulnerabilitiesPage comma severity: %v", err)
	}
	if total != 2 || len(got) != 2 {
		t.Fatalf("expected 2 critical/high vulns, got total=%d rows=%+v", total, got)
	}

	if err := database.AddURL(scanID, database.URLRecord{
		RawURL:     "https://api.example.com/v1/orders",
		StatusCode: 200,
		Source:     "httpx",
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.AddEndpoints(scanID, []database.Endpoint{
		{URL: "https://api.example.com/v1/orders", Method: "GET", Source: "jsluice"},
		{URL: "https://api.example.com/v1/users", Method: "POST", Source: "jsluice"},
	}); err != nil {
		t.Fatal(err)
	}

	rois, roiTotal, err := database.QueryROIPage(scanID, true, "", 10, 0)
	if err != nil || roiTotal != 1 {
		t.Fatalf("QueryROIPage jsluice ROI: total=%d err=%v", roiTotal, err)
	}
	if rois[0].LinkFinderCount != 2 {
		t.Errorf("expected jsluice endpoints counted in LinkFinderCount=2, got %d", rois[0].LinkFinderCount)
	}
}
