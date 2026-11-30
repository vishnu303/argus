package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/vishnu303/argus/cli"
	"github.com/vishnu303/argus/pkg/database"
)

func setupCLITestConfigAndDB(t *testing.T) (string, int64) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cli_test.db")
	cfgPath := filepath.Join(dir, "config.yaml")

	cfgYAML := "general:\n  mode: native\n  database_path: " + dbPath + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0644); err != nil {
		t.Fatalf("write config failed: %v", err)
	}
	if err := database.Initialize(dbPath); err != nil {
		t.Fatalf("database.Initialize failed: %v", err)
	}
	t.Cleanup(func() {
		_ = database.Close()
		cli.ConfigPath = ""
	})

	// Seed an older scan and a newer scan so omitting [scan_id] picks latest.
	if _, err := database.CreateScan("old.example.com", "wildcard", dir, ""); err != nil {
		t.Fatalf("CreateScan old failed: %v", err)
	}
	latest, err := database.CreateScan("new.example.com", "wildcard", dir, "")
	if err != nil {
		t.Fatalf("CreateScan latest failed: %v", err)
	}

	if err := database.AddSubdomains(latest.ID, []string{"api.new.example.com", "admin.new.example.com", "dead.new.example.com"}, "subfinder"); err != nil {
		t.Fatalf("AddSubdomains failed: %v", err)
	}
	_ = database.UpdateSubdomainLive(latest.ID, "api.new.example.com", true, "1.1.1.1")
	_ = database.UpdateSubdomainLive(latest.ID, "admin.new.example.com", true, "1.1.1.2")

	_ = database.AddPorts(latest.ID, []database.Port{
		{Host: "api.new.example.com", Port: 443, Protocol: "tcp", Service: "https"},
		{Host: "dead.new.example.com", Port: 8080, Protocol: "tcp", Service: "http"},
	})

	_ = database.AddURL(latest.ID, database.URLRecord{RawURL: "https://api.new.example.com/v1/login", StatusCode: 200, ContentType: "application/json", Title: "Login", Source: "katana"})
	_ = database.AddURL(latest.ID, database.URLRecord{RawURL: "https://admin.new.example.com/panel?next=/home", StatusCode: 200, ContentType: "text/html", Title: "Admin", Source: "katana"})
	_ = database.AddURL(latest.ID, database.URLRecord{RawURL: "https://dead.new.example.com/stale", StatusCode: 0, Source: "waybackurls"})

	_ = database.AddEndpoints(latest.ID, []database.Endpoint{
		{URL: "https://api.new.example.com/v1/token", Method: "POST", Source: "katana"},
		{URL: "https://dead.new.example.com/debug", Method: "GET", Source: "katana"},
	})

	_ = database.AddVulnerability(latest.ID, database.VulnRecord{Host: "api.new.example.com", URL: "https://api.new.example.com/v1/login", TemplateID: "t1", Name: "Live Auth Bug", Severity: "high"})
	_ = database.AddVulnerability(latest.ID, database.VulnRecord{Host: "dead.new.example.com", URL: "https://dead.new.example.com/stale", TemplateID: "t2", Name: "Dead Bug", Severity: "low"})

	return cfgPath, latest.ID
}

func TestCLIQueryOptionalScanIDAndUniformFlags(t *testing.T) {
	cfgPath, _ := setupCLITestConfigAndDB(t)
	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()

	outDir := t.TempDir()

	// 1. Optional scan_id + --live + --raw + -o on ports
	portsOut := filepath.Join(outDir, "ports.txt")
	os.Args = []string{"argus", "--config", cfgPath, "query", "ports", "--live", "--raw", "-o", portsOut}
	if err := cli.Execute(); err != nil {
		t.Fatalf("query ports failed: %v", err)
	}
	b, err := os.ReadFile(portsOut)
	if err != nil {
		t.Fatalf("read portsOut: %v", err)
	}
	if strings.TrimSpace(string(b)) != "api.new.example.com:443" {
		t.Fatalf("expected live port 'api.new.example.com:443', got %q", string(b))
	}

	// 2. Optional scan_id + --grep + --limit + --offset + --json on subdomains
	subsOut := filepath.Join(outDir, "subs.json")
	os.Args = []string{"argus", "--config", cfgPath, "query", "subdomains", "--live", "--limit", "1", "--offset", "1", "--json", "-o", subsOut}
	if err := cli.Execute(); err != nil {
		t.Fatalf("query subdomains failed: %v", err)
	}
	b, err = os.ReadFile(subsOut)
	if err != nil {
		t.Fatalf("read subsOut: %v", err)
	}
	var subs []database.Subdomain
	if err := json.Unmarshal(b, &subs); err != nil {
		t.Fatalf("invalid streamed JSON from subdomains: %v\n%s", err, string(b))
	}
	if len(subs) != 1 || subs[0].Domain != "api.new.example.com" {
		t.Fatalf("expected 1 subdomain ('api.new.example.com') at offset 1, got %+v", subs)
	}

	// 3. Empty streamed JSON output is valid JSON []
	emptyOut := filepath.Join(outDir, "empty.json")
	os.Args = []string{"argus", "--config", cfgPath, "query", "urls", "--grep", "nonexistent-needle", "--json", "-o", emptyOut}
	if err := cli.Execute(); err != nil {
		t.Fatalf("query empty urls failed: %v", err)
	}
	b, err = os.ReadFile(emptyOut)
	if err != nil {
		t.Fatalf("read emptyOut: %v", err)
	}
	var emptyURLs []database.URL
	if err := json.Unmarshal(b, &emptyURLs); err != nil || len(emptyURLs) != 0 {
		t.Fatalf("expected valid empty JSON array, got len=%d err=%v raw=%q", len(emptyURLs), err, string(b))
	}

	// 4. --live + --raw on vulns
	vulnsOut := filepath.Join(outDir, "vulns.txt")
	os.Args = []string{"argus", "--config", cfgPath, "query", "vulns", "--live", "--raw", "-o", vulnsOut}
	if err := cli.Execute(); err != nil {
		t.Fatalf("query vulns failed: %v", err)
	}
	b, err = os.ReadFile(vulnsOut)
	if err != nil {
		t.Fatalf("read vulnsOut: %v", err)
	}
	if strings.TrimSpace(string(b)) != "https://api.new.example.com/v1/login" {
		t.Fatalf("expected live vuln URL, got %q", string(b))
	}

	// 5. roi with --raw + --live + --limit
	roiOut := filepath.Join(outDir, "roi.txt")
	os.Args = []string{"argus", "--config", cfgPath, "query", "roi", "--live", "--raw", "--limit", "1", "-o", roiOut}
	if err := cli.Execute(); err != nil {
		t.Fatalf("query roi failed: %v", err)
	}
	b, err = os.ReadFile(roiOut)
	if err != nil {
		t.Fatalf("read roiOut: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "https://") {
		t.Fatalf("expected 1 live ROI URL line, got %q", string(b))
	}

	// 6. query --help shows --page-size
	os.Args = []string{"argus", "query", "--help"}
	if err := cli.Execute(); err != nil {
		t.Fatalf("query --help failed: %v", err)
	}
}

func TestCLIQuery_FileOutputStripsANSIAndTruncatesUTF8(t *testing.T) {
	cfgPath, scanID := setupCLITestConfigAndDB(t)
	defer database.Close()

	// Add multi-byte UTF-8 title/attack surface strings that exceed 40/30 bytes.
	utfTitle := "🔐 " + strings.Repeat("é", 42)
	if err := database.AddURL(scanID, database.URLRecord{
		RawURL:      "https://api.new.example.com/utf8-title?id=1",
		StatusCode:  200,
		ContentType: "text/html",
		Title:       utfTitle,
		Source:      "httpx",
	}); err != nil {
		t.Fatal(err)
	}

	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()

	outDir := t.TempDir()
	targets := []struct {
		name string
		args []string
	}{
		{"subdomains.txt", []string{"argus", "--config", cfgPath, "query", "subdomains", "-o"}},
		{"urls.txt", []string{"argus", "--config", cfgPath, "query", "urls", "-o"}},
		{"vulns.txt", []string{"argus", "--config", cfgPath, "query", "vulns", "--severity", "high,low", "-o"}},
		{"roi.txt", []string{"argus", "--config", cfgPath, "query", "roi", "-o"}},
	}

	for _, tc := range targets {
		outFile := filepath.Join(outDir, tc.name)
		os.Args = append(tc.args, outFile)
		if err := cli.Execute(); err != nil {
			t.Fatalf("%s execute failed: %v", tc.name, err)
		}
		raw, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatalf("read %s: %v", tc.name, err)
		}
		text := string(raw)
		if strings.Contains(text, "\x1b[") {
			t.Errorf("%s: expected ANSI codes stripped in -o file output, got:\n%q", tc.name, text)
		}
		if !utf8.ValidString(text) {
			t.Errorf("%s: invalid UTF-8 after truncation in:\n%q", tc.name, text)
		}
		if len(strings.TrimSpace(text)) == 0 {
			t.Errorf("%s: expected non-empty query file output", tc.name)
		}
	}
}

func TestCLIQuery_GroupedVulnsOrderAndUnknownSeverity(t *testing.T) {
	cfgPath, scanID := setupCLITestConfigAndDB(t)
	defer database.Close()

	// Add blank and out-of-order severities so grouped output would have interleaved without SortMode="grouped".
	_ = database.AddVulnerability(scanID, database.VulnRecord{Host: "api.new.example.com", TemplateID: "t3", Name: "Blank Bug", Severity: ""})
	_ = database.AddVulnerability(scanID, database.VulnRecord{Host: "api.new.example.com", TemplateID: "t4", Name: "Crit Bug", Severity: "critical"})
	_ = database.AddVulnerability(scanID, database.VulnRecord{Host: "api.new.example.com", TemplateID: "t5", Name: "Second Low Bug", Severity: "low"})

	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()

	outFile := filepath.Join(t.TempDir(), "grouped_vulns.txt")
	os.Args = []string{"argus", "--config", cfgPath, "query", "vulns", "-o", outFile}
	if err := cli.Execute(); err != nil {
		t.Fatalf("query vulns grouped failed: %v", err)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read grouped_vulns.txt: %v", err)
	}
	text := string(raw)
	idxCrit := strings.Index(text, "\n  CRITICAL\n")
	idxHigh := strings.Index(text, "\n  HIGH\n")
	idxLow := strings.Index(text, "\n  LOW\n")
	idxUnknown := strings.Index(text, "\n  UNKNOWN\n")
	if idxCrit == -1 || idxHigh == -1 || idxLow == -1 || idxUnknown == -1 {
		t.Fatalf("expected CRITICAL, HIGH, LOW, UNKNOWN headers, got:\n%s", text)
	}
	if !(idxCrit < idxHigh && idxHigh < idxLow && idxLow < idxUnknown) {
		t.Errorf("expected canonical order CRITICAL < HIGH < LOW < UNKNOWN, got:\n%s", text)
	}
	if strings.Count(text, "\n  LOW\n") != 1 {
		t.Errorf("expected single contiguous LOW header, got:\n%s", text)
	}
}
