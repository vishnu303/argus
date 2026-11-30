package database_test

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/vishnu303/chaathan/pkg/database"
)

func setupOptTestDB(t *testing.T) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "opt_test.db")
	if err := database.Initialize(dbPath); err != nil {
		t.Fatalf("database.Initialize failed: %v", err)
	}
	t.Cleanup(func() {
		_ = database.Close()
	})
}

func seedPaginationScan(t *testing.T, count int) int64 {
	t.Helper()
	scan, err := database.CreateScan("example.com", "wildcard", t.TempDir(), "")
	if err != nil {
		t.Fatalf("CreateScan failed: %v", err)
	}
	sevs := []string{"critical", "high", "medium", "low", "info"}
	sources := []string{"subfinder", "assetfinder", "katana"}
	methods := []string{"GET", "POST", "PUT"}
	services := []string{"https", "http", "ssh"}

	for i := 0; i < count; i++ {
		dom := fmt.Sprintf("sub-%03d.example.com", i)
		if err := database.AddSubdomains(scan.ID, []string{dom}, sources[i%len(sources)]); err != nil {
			t.Fatalf("AddSubdomains failed: %v", err)
		}
		isLive := i%2 == 0
		if err := database.UpdateSubdomainLive(scan.ID, dom, isLive, fmt.Sprintf("10.0.0.%d", (i%200)+1)); err != nil {
			t.Fatalf("UpdateSubdomainLive failed: %v", err)
		}

		portNum := 8000 + (count - i)
		if i%3 == 0 {
			portNum = 443
		}
		if err := database.AddPorts(scan.ID, []database.Port{{Host: dom, Port: portNum, Protocol: "tcp", Service: services[i%len(services)]}}); err != nil {
			t.Fatalf("AddPorts failed: %v", err)
		}

		sev := sevs[i%len(sevs)]
		uStr := fmt.Sprintf("https://%s/path/%03d?id=%d", dom, i, i)
		if err := database.AddVulnerability(scan.ID, database.VulnRecord{Host: dom, URL: uStr, TemplateID: fmt.Sprintf("tpl-%03d", i), Name: fmt.Sprintf("Finding-%03d", count-i), Severity: sev}); err != nil {
			t.Fatalf("AddVulnerability failed: %v", err)
		}

		status := 200
		if !isLive {
			status = 404
		}
		if err := database.AddURL(scan.ID, database.URLRecord{RawURL: uStr, StatusCode: status, ContentType: "text/html", Title: fmt.Sprintf("Title %d", i), Tech: `["Nginx"]`, Source: sources[i%len(sources)]}); err != nil {
			t.Fatalf("AddURL failed: %v", err)
		}

		// Intentionally repeat URL paths with different methods to verify (url, id) keyset stability.
		epURL := fmt.Sprintf("https://%s/api/v1/resource/%03d", dom, i/2)
		if err := database.AddEndpoints(scan.ID, []database.Endpoint{{URL: epURL, Method: methods[i%len(methods)], Source: sources[i%len(sources)]}}); err != nil {
			t.Fatalf("AddEndpoints failed: %v", err)
		}
	}
	return scan.ID
}

func hasColumn(t *testing.T, table, col string) bool {
	t.Helper()
	rows, err := database.DB.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		t.Fatalf("PRAGMA table_info(%s): %v", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			t.Fatalf("scan pragma: %v", err)
		}
		if name == col {
			return true
		}
	}
	return false
}

func hasIndex(t *testing.T, table, idxName string) bool {
	t.Helper()
	rows, err := database.DB.Query(`PRAGMA index_list(` + table + `)`)
	if err != nil {
		t.Fatalf("PRAGMA index_list(%s): %v", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var seq int
		var name, origin string
		var unique, partial int
		if err := rows.Scan(&seq, &name, &unique, &origin, &partial); err != nil {
			t.Fatalf("scan index_list: %v", err)
		}
		if name == idxName {
			return true
		}
	}
	return false
}

func TestMigrateSchemaAddsAndBackfillsNormHost(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open legacy failed: %v", err)
	}

	legacySchema := `
	CREATE TABLE scans (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		target TEXT NOT NULL,
		type TEXT NOT NULL,
		status TEXT DEFAULT 'running',
		started_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		completed_at DATETIME,
		result_dir TEXT,
		config TEXT
	);
	CREATE TABLE subdomains (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		domain TEXT NOT NULL,
		source TEXT,
		is_live BOOLEAN DEFAULT FALSE,
		ip_address TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(scan_id, domain)
	);
	CREATE TABLE ports (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		host TEXT NOT NULL,
		port INTEGER NOT NULL,
		protocol TEXT DEFAULT 'tcp',
		service TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(scan_id, host, port)
	);
	CREATE TABLE urls (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		url TEXT NOT NULL,
		host TEXT,
		status_code INTEGER,
		content_type TEXT,
		title TEXT,
		tech TEXT,
		source TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(scan_id, url)
	);
	CREATE TABLE host_metadata (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		host TEXT NOT NULL,
		status_code INTEGER,
		title TEXT,
		tech TEXT,
		content_type TEXT,
		content_length INTEGER DEFAULT 0,
		headers TEXT,
		csp TEXT,
		has_js_secrets BOOLEAN DEFAULT FALSE,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(scan_id, host)
	);
	CREATE TABLE url_metadata (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		url TEXT NOT NULL,
		host TEXT,
		status_code INTEGER,
		title TEXT,
		tech TEXT,
		content_type TEXT,
		content_length INTEGER DEFAULT 0,
		headers TEXT,
		csp TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(scan_id, url)
	);
	CREATE TABLE vulnerabilities (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		host TEXT NOT NULL,
		url TEXT,
		template_id TEXT,
		name TEXT NOT NULL,
		severity TEXT NOT NULL,
		description TEXT,
		matcher TEXT,
		evidence TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(scan_id, host, template_id, url)
	);
	CREATE TABLE endpoints (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		url TEXT NOT NULL,
		host TEXT,
		method TEXT,
		source TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(scan_id, url, method)
	);
	CREATE TABLE gf_matches (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		url TEXT NOT NULL,
		pattern TEXT NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(scan_id, url, pattern)
	);
	INSERT INTO scans (id, target, type, status) VALUES (1, 'example.com', 'wildcard', 'completed');
	INSERT INTO subdomains (scan_id, domain, source, is_live, ip_address) VALUES (1, 'api.example.com', 'subfinder', 1, '1.2.3.4');
	INSERT INTO subdomains (scan_id, domain, source, is_live, ip_address) VALUES (1, 'dead.example.com', 'subfinder', 0, '');
	INSERT INTO ports (scan_id, host, port, protocol, service) VALUES (1, '  API.Example.com ', 8443, 'tcp', 'https');
	INSERT INTO ports (scan_id, host, port, protocol, service) VALUES (1, 'dead.example.com', 8080, 'tcp', 'http');
	INSERT INTO vulnerabilities (scan_id, host, url, template_id, name, severity) VALUES (1, 'https://API.Example.com:8443/v1', 'https://API.Example.com:8443/v1/login', 't1', 'Live Bug', 'high');
	INSERT INTO vulnerabilities (scan_id, host, url, template_id, name, severity) VALUES (1, 'dead.example.com', 'http://dead.example.com', 't2', 'Dead Bug', 'low');
	INSERT INTO endpoints (scan_id, url, host, method, source) VALUES (1, 'https://api.example.com/v1/users', '  API.Example.com ', 'GET', 'katana');
	INSERT INTO endpoints (scan_id, url, host, method, source) VALUES (1, 'http://dead.example.com/v1/nope', 'dead.example.com', 'GET', 'katana');
	`
	if _, err := raw.Exec(legacySchema); err != nil {
		_ = raw.Close()
		t.Fatalf("seed legacy schema failed: %v", err)
	}
	_ = raw.Close()

	if err := database.Initialize(dbPath); err != nil {
		t.Fatalf("database.Initialize on legacy db failed: %v", err)
	}
	t.Cleanup(func() {
		_ = database.Close()
	})

	for _, tbl := range []string{"ports", "vulnerabilities", "endpoints"} {
		if !hasColumn(t, tbl, "norm_host") {
			t.Fatalf("expected norm_host column on %s after migration", tbl)
		}
		if !hasIndex(t, tbl, "idx_"+tbl[:len(tbl)-1]+"_scan_norm_host") && tbl == "ports" {
			// Check exact index names created by migrateSchema
		}
	}
	for table, idx := range map[string]string{
		"ports":           "idx_ports_scan_norm_host",
		"vulnerabilities": "idx_vulns_scan_norm_host",
		"endpoints":       "idx_endpoints_scan_norm_host",
	} {
		if !hasIndex(t, table, idx) {
			t.Fatalf("expected index %s on %s", idx, table)
		}
	}

	var backfilledVulnHost string
	if err := database.DB.QueryRow(`SELECT norm_host FROM vulnerabilities WHERE name = 'Live Bug'`).Scan(&backfilledVulnHost); err != nil {
		t.Fatalf("query backfilled norm_host: %v", err)
	}
	if backfilledVulnHost != "api.example.com" {
		t.Fatalf("expected normalized host 'api.example.com', got %q", backfilledVulnHost)
	}

	ctx := context.Background()
	ports, pTotal, err := database.QueryPortsPageWithOpts(ctx, 1, database.PageQueryOptions{LiveOnly: true, KnownTotal: -1})
	if err != nil || pTotal != 1 || len(ports) != 1 || ports[0].Port != 8443 {
		t.Fatalf("expected 1 live port (8443), got len=%d total=%d err=%v", len(ports), pTotal, err)
	}
	vulns, vTotal, err := database.QueryVulnerabilitiesPageWithOpts(ctx, 1, database.PageQueryOptions{LiveOnly: true, KnownTotal: -1})
	if err != nil || vTotal != 1 || len(vulns) != 1 || vulns[0].Name != "Live Bug" {
		t.Fatalf("expected 1 live vuln ('Live Bug'), got len=%d total=%d err=%v", len(vulns), vTotal, err)
	}
	eps, eTotal, err := database.QueryEndpointsPageWithOpts(ctx, 1, database.PageQueryOptions{LiveOnly: true, KnownTotal: -1})
	if err != nil || eTotal != 1 || len(eps) != 1 || eps[0].URL != "https://api.example.com/v1/users" {
		t.Fatalf("expected 1 live endpoint, got len=%d total=%d err=%v", len(eps), eTotal, err)
	}
}

func assertKeysetParity[T any](
	t *testing.T,
	name string,
	totalExpected int,
	pageSize int,
	keyFn func(T) string,
	queryFn func(ctx context.Context, opts database.PageQueryOptions) ([]T, int, error),
) {
	t.Helper()
	ctx := context.Background()
	numPages := (totalExpected + pageSize - 1) / pageSize

	offsetKeys := make([][]string, numPages)
	for p := 0; p < numPages; p++ {
		rows, total, err := queryFn(ctx, database.PageQueryOptions{Limit: pageSize, Offset: p * pageSize, KnownTotal: -1})
		if err != nil {
			t.Fatalf("%s offset page %d err: %v", name, p, err)
		}
		if total != totalExpected {
			t.Fatalf("%s expected total %d, got %d", name, totalExpected, total)
		}
		for _, r := range rows {
			offsetKeys[p] = append(offsetKeys[p], keyFn(r))
		}
	}

	// Step forward using cursors + KnownTotal cache
	firstCursors := make([]*database.PageCursor, numPages)
	var cur *database.PageCursor
	for p := 0; p < numPages; p++ {
		var pair database.PageCursorPair
		knownTotal := -1
		if p > 0 {
			knownTotal = totalExpected
		}
		rows, total, err := queryFn(ctx, database.PageQueryOptions{
			Limit:         pageSize,
			Offset:        p * pageSize,
			KnownTotal:    knownTotal,
			Cursor:        cur,
			ResultCursors: &pair,
		})
		if err != nil || total != totalExpected {
			t.Fatalf("%s forward cursor page %d: total=%d err=%v", name, p, total, err)
		}
		var keys []string
		for _, r := range rows {
			keys = append(keys, keyFn(r))
		}
		if !slices.Equal(keys, offsetKeys[p]) {
			t.Fatalf("%s forward page %d mismatch:\n cursor=%v\n offset=%v", name, p, keys, offsetKeys[p])
		}
		firstCursors[p] = pair.First
		if pair.Last != nil {
			next := *pair.Last
			next.Direction = 1
			cur = &next
		}
	}

	// Step backward from last page -> page 0
	for p := numPages - 1; p > 0; p-- {
		targetPage := p - 1
		prevCur := *firstCursors[p]
		prevCur.Direction = -1
		rows, _, err := queryFn(ctx, database.PageQueryOptions{
			Limit:      pageSize,
			KnownTotal: totalExpected,
			Cursor:     &prevCur,
		})
		if err != nil {
			t.Fatalf("%s backward cursor to page %d err: %v", name, targetPage, err)
		}
		var keys []string
		for _, r := range rows {
			keys = append(keys, keyFn(r))
		}
		if !slices.Equal(keys, offsetKeys[targetPage]) {
			t.Fatalf("%s backward page %d mismatch:\n cursor=%v\n offset=%v", name, targetPage, keys, offsetKeys[targetPage])
		}
	}
}

func TestKeysetPaginationParityAllTabs(t *testing.T) {
	setupOptTestDB(t)
	scanID := seedPaginationScan(t, 25)
	const pageSize = 7

	assertKeysetParity(t, "subdomains", 25, pageSize,
		func(s database.Subdomain) string { return s.Domain },
		func(ctx context.Context, opts database.PageQueryOptions) ([]database.Subdomain, int, error) {
			return database.QuerySubdomainsPageWithOpts(ctx, scanID, opts)
		},
	)
	assertKeysetParity(t, "ports", 25, pageSize,
		func(p database.Port) string { return fmt.Sprintf("%s:%d:%d", p.Host, p.Port, p.ID) },
		func(ctx context.Context, opts database.PageQueryOptions) ([]database.Port, int, error) {
			return database.QueryPortsPageWithOpts(ctx, scanID, opts)
		},
	)
	assertKeysetParity(t, "vulns", 25, pageSize,
		func(v database.Vulnerability) string { return fmt.Sprintf("%s:%d", v.Severity, v.ID) },
		func(ctx context.Context, opts database.PageQueryOptions) ([]database.Vulnerability, int, error) {
			return database.QueryVulnerabilitiesPageWithOpts(ctx, scanID, opts)
		},
	)
	assertKeysetParity(t, "urls", 25, pageSize,
		func(u database.URL) string { return u.URL },
		func(ctx context.Context, opts database.PageQueryOptions) ([]database.URL, int, error) {
			return database.QueryURLsPageWithOpts(ctx, scanID, opts)
		},
	)
	assertKeysetParity(t, "endpoints", 25, pageSize,
		func(e database.Endpoint) string { return fmt.Sprintf("%s|%s|%d", e.URL, e.Method, e.ID) },
		func(ctx context.Context, opts database.PageQueryOptions) ([]database.Endpoint, int, error) {
			return database.QueryEndpointsPageWithOpts(ctx, scanID, opts)
		},
	)
	assertKeysetParity(t, "roi", 25, pageSize,
		func(r database.URLROI) string { return r.URL },
		func(ctx context.Context, opts database.PageQueryOptions) ([]database.URLROI, int, error) {
			return database.QueryROIPageWithOpts(ctx, scanID, opts)
		},
	)
}

func TestSortModesAndStreamingAndTUIScanCounts(t *testing.T) {
	setupOptTestDB(t)
	first, err := database.CreateScan("first.com", "wildcard", t.TempDir(), "")
	if err != nil {
		t.Fatalf("CreateScan first: %v", err)
	}
	scanID := seedPaginationScan(t, 12)
	if scanID <= first.ID {
		t.Fatalf("expected newer scan ID > %d", first.ID)
	}

	latestID, err := database.GetLatestScanID()
	if err != nil || latestID != scanID {
		t.Fatalf("expected latest scan ID %d, got %d err=%v", scanID, latestID, err)
	}

	ctx := context.Background()
	counts, err := database.GetTUIScanCounts(ctx, scanID)
	if err != nil {
		t.Fatalf("GetTUIScanCounts failed: %v", err)
	}
	if counts.Subdomains != 12 || counts.Ports != 12 || counts.Vulns != 12 || counts.URLs != 12 || counts.Endpoints != 12 {
		t.Fatalf("unexpected TUIScanCounts: %+v", counts)
	}

	// Verify sort orders
	subsLive, _, err := database.QuerySubdomainsPageWithOpts(ctx, scanID, database.PageQueryOptions{SortMode: "live", Limit: 12, KnownTotal: -1})
	if err != nil || len(subsLive) != 12 || !subsLive[0].IsLive || subsLive[11].IsLive {
		t.Fatalf("unexpected live-sorted subdomains order: err=%v firstLive=%v lastLive=%v", err, len(subsLive) > 0 && subsLive[0].IsLive, len(subsLive) == 12 && subsLive[11].IsLive)
	}

	portsByPort, _, err := database.QueryPortsPageWithOpts(ctx, scanID, database.PageQueryOptions{SortMode: "port", Limit: 12, KnownTotal: -1})
	if err != nil || len(portsByPort) != 12 || portsByPort[0].Port > portsByPort[len(portsByPort)-1].Port {
		t.Fatalf("unexpected port-sorted order: err=%v", err)
	}

	vulnsByName, _, err := database.QueryVulnerabilitiesPageWithOpts(ctx, scanID, database.PageQueryOptions{SortMode: "name", Limit: 12, KnownTotal: -1})
	if err != nil || len(vulnsByName) != 12 || strings.ToLower(vulnsByName[0].Name) > strings.ToLower(vulnsByName[len(vulnsByName)-1].Name) {
		t.Fatalf("unexpected name-sorted vulns order: err=%v", err)
	}

	urlsByStatus, _, err := database.QueryURLsPageWithOpts(ctx, scanID, database.PageQueryOptions{SortMode: "status", Limit: 12, KnownTotal: -1})
	if err != nil || len(urlsByStatus) != 12 || urlsByStatus[0].StatusCode > urlsByStatus[len(urlsByStatus)-1].StatusCode {
		t.Fatalf("unexpected status-sorted urls order: err=%v", err)
	}

	epsByMethod, _, err := database.QueryEndpointsPageWithOpts(ctx, scanID, database.PageQueryOptions{SortMode: "method", Limit: 12, KnownTotal: -1})
	if err != nil || len(epsByMethod) != 12 || strings.ToLower(epsByMethod[0].Method) > strings.ToLower(epsByMethod[len(epsByMethod)-1].Method) {
		t.Fatalf("unexpected method-sorted endpoints order: err=%v", err)
	}

	roisByStatus, _, err := database.QueryROIPageWithOpts(ctx, scanID, database.PageQueryOptions{SortMode: "status", Limit: 12, KnownTotal: -1})
	if err != nil || len(roisByStatus) != 12 || roisByStatus[0].StatusCode > roisByStatus[len(roisByStatus)-1].StatusCode {
		t.Fatalf("unexpected status-sorted ROI order: err=%v", err)
	}

	// Verify streaming links across limit/offset/filter
	var links []string
	err = database.StreamFilteredLinks(ctx, 1, scanID, database.PageQueryOptions{LiveOnly: true, Limit: 3, Offset: 1}, func(link string) error {
		links = append(links, link)
		return nil
	})
	if err != nil || len(links) != 3 {
		t.Fatalf("expected 3 streamed port links with Limit=3 Offset=1, got %d err=%v", len(links), err)
	}
	if !strings.Contains(links[0], ":") {
		t.Fatalf("expected formatted host:port link, got %q", links[0])
	}
}
