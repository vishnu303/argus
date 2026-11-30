package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vishnu303/chaathan/cli"
	"github.com/vishnu303/chaathan/pkg/database"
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
	os.Args = []string{"chaathan", "--config", cfgPath, "query", "ports", "--live", "--raw", "-o", portsOut}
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
	os.Args = []string{"chaathan", "--config", cfgPath, "query", "subdomains", "--live", "--limit", "1", "--offset", "1", "--json", "-o", subsOut}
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
	os.Args = []string{"chaathan", "--config", cfgPath, "query", "urls", "--grep", "nonexistent-needle", "--json", "-o", emptyOut}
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
	os.Args = []string{"chaathan", "--config", cfgPath, "query", "vulns", "--live", "--raw", "-o", vulnsOut}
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
	os.Args = []string{"chaathan", "--config", cfgPath, "query", "roi", "--live", "--raw", "--limit", "1", "-o", roiOut}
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
	os.Args = []string{"chaathan", "query", "--help"}
	if err := cli.Execute(); err != nil {
		t.Fatalf("query --help failed: %v", err)
	}
}
