package wildcard_flow_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/runner"
	"github.com/vishnu303/argus/pkg/tools"
	"github.com/vishnu303/argus/pkg/wildcard_flow"
)

// TestGatherJSURLs_IncludesFfuf verifies JS URL gathering pulls from crawler
// outputs AND ffuf discoveries, dedupes across sources, and filters out
// third-party vendor libraries and non-JS URLs.
func TestGatherJSURLs_IncludesFfuf(t *testing.T) {
	tmpDir := t.TempDir()

	katanaFile := filepath.Join(tmpDir, "katana.txt")
	katanaLines := []string{
		"http://example.com/static/app.js",
		"http://example.com/vendor/jquery.min.js",    // vendor lib -> filtered
		"http://example.com/index.html",              // not JS -> filtered
		"http://example.com/assets/main.js [script]", // gospider-style tagged line
	}
	if err := os.WriteFile(katanaFile, []byte(strings.Join(katanaLines, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	ffufFile := filepath.Join(tmpDir, "ffuf_discovered_urls.txt")
	ffufLines := []string{
		"http://example.com/discovered/bundle.js",
		"http://example.com/static/app.js", // duplicate of katana entry
	}
	if err := os.WriteFile(ffufFile, []byte(strings.Join(ffufLines, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	c := &wildcard_flow.Ctx{}
	c.F.KatanaOut = katanaFile
	c.F.FfufDiscoveredURLs = ffufFile

	got := wildcard_flow.GatherJSURLs(c)

	want := map[string]bool{
		"http://example.com/static/app.js":        false,
		"http://example.com/assets/main.js":       false,
		"http://example.com/discovered/bundle.js": false,
	}
	if len(got) != len(want) {
		t.Fatalf("expected %d JS URLs, got %v", len(want), got)
	}
	for _, u := range got {
		if _, ok := want[u]; !ok {
			t.Errorf("unexpected JS URL: %q", u)
		}
		want[u] = true
	}
	for u, seen := range want {
		if !seen {
			t.Errorf("missing expected JS URL: %q", u)
		}
	}
}

// TestWriteJSOutputFiles_SyncsSubdomainsToDB verifies late-discovered JS
// subdomains are persisted into the subdomains table with source "js" and
// appended to the consolidated subdomain list.
func TestWriteJSOutputFiles_SyncsSubdomainsToDB(t *testing.T) {
	paths.ResetForTest()
	tempDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tempDir)
	_ = paths.Init()

	dbPath := filepath.Join(tempDir, "test.db")
	if err := database.Initialize(dbPath); err != nil {
		t.Fatalf("failed to init db: %v", err)
	}
	defer database.Close()

	scanRecord, err := database.CreateScan("example.com", "wildcard", tempDir, "{}")
	if err != nil {
		t.Fatalf("failed to create scan: %v", err)
	}

	consolidated := filepath.Join(tempDir, "all_subdomains.txt")
	if err := os.WriteFile(consolidated, []byte("known.example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}

	c := &wildcard_flow.Ctx{ScanID: scanRecord.ID}
	c.F.JSEndpointsOut = filepath.Join(tempDir, "js_endpoints.txt")
	c.F.JSSecretsOut = filepath.Join(tempDir, "js_secrets.txt")
	c.F.JSSubdomainsOut = filepath.Join(tempDir, "js_subdomains.txt")
	c.F.ConsolidatedSubs = consolidated

	_, subs := wildcard_flow.WriteJSOutputFiles(c, nil, nil, []string{
		"js.example.com",
		"js.example.com", // duplicate -> deduped
	})

	if len(subs) != 1 || subs[0] != "js.example.com" {
		t.Fatalf("expected [js.example.com], got %v", subs)
	}

	dbSubs, err := database.GetSubdomains(scanRecord.ID)
	if err != nil {
		t.Fatalf("failed to query subdomains: %v", err)
	}
	found := false
	for _, s := range dbSubs {
		if s.Domain == "js.example.com" {
			found = true
			if s.Source != "js" {
				t.Errorf("expected source 'js', got %q", s.Source)
			}
		}
	}
	if !found {
		t.Error("expected js.example.com to be synced into the subdomains table")
	}

	data, err := os.ReadFile(consolidated)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "js.example.com") {
		t.Error("expected js.example.com appended to consolidated subdomains")
	}
}

func TestGatherJSURLs_LiveFilterAndCacheBusterDedup(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.HttpxLiveHosts), 0755)

	_ = os.WriteFile(files.HttpxLiveHosts, []byte("https://live.example.com\n"), 0644)
	_ = os.WriteFile(files.KatanaOut, []byte("https://live.example.com/app.js?v=1\n"), 0644)
	_ = os.WriteFile(files.WaybackOut, []byte(
		"https://live.example.com/app.js?v=2\n"+ // cache-buster dupe of KatanaOut
			"https://dead.example.com/old.js\n"+ // host not in HttpxLiveHosts -> filtered
			"https://live.example.com/archive.js\n",
	), 0644)

	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		F:         files,
	}

	got := wildcard_flow.GatherJSURLs(c)
	if len(got) != 2 {
		t.Fatalf("expected 2 deduplicated live-host JS URLs, got %v", got)
	}
	if got[0] != "https://live.example.com/app.js?v=1" || got[1] != "https://live.example.com/archive.js" {
		t.Errorf("unexpected JS URLs: %v", got)
	}
}

type jsReprobeFakeRunner struct{}

func (r *jsReprobeFakeRunner) Run(ctx context.Context, cmd string, args []string, opts ...runner.Option) (string, error) {
	if cmd == "httpx" {
		for i, a := range args {
			if a == "-o" && i+1 < len(args) {
				_ = os.WriteFile(args[i+1], []byte(`{"url":"https://js.example.com","status_code":200}`+"\n"), 0644)
			}
		}
	}
	return "", nil
}

func TestReprobeJSSubdomains_MergesLiveHosts(t *testing.T) {
	paths.ResetForTest()
	tmpDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tmpDir)
	_ = paths.Init()
	if err := database.Initialize(filepath.Join(tmpDir, "js_reprobe.db")); err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	scanRec, err := database.CreateScan("example.com", "wildcard", tmpDir, "{}")
	if err != nil {
		t.Fatal(err)
	}

	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.HttpxLiveHosts), 0755)
	_ = os.WriteFile(files.ConsolidatedSubs, []byte("app.example.com\n"), 0644)
	_ = os.WriteFile(files.HttpxLiveHosts, []byte("https://app.example.com\n"), 0644)

	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		GoCtx:     context.Background(),
		ScanID:    scanRec.ID,
		F:         files,
		Tb:        tools.New(&jsReprobeFakeRunner{}),
	}

	fresh := wildcard_flow.FilterNewConsolidatedSubs(c, []string{"app.example.com", "js.example.com"})
	if len(fresh) != 1 || fresh[0] != "js.example.com" {
		t.Fatalf("expected [js.example.com] as fresh JS sub, got %v", fresh)
	}

	wildcard_flow.ReprobeJSSubdomains(c, fresh)

	liveBytes, _ := os.ReadFile(files.HttpxLiveHosts)
	if !strings.Contains(string(liveBytes), "https://js.example.com") {
		t.Errorf("expected https://js.example.com merged into HttpxLiveHosts, got %q", string(liveBytes))
	}
	subsBytes, _ := os.ReadFile(files.ConsolidatedSubs)
	if !strings.Contains(string(subsBytes), "js.example.com") {
		t.Errorf("expected js.example.com merged into ConsolidatedSubs, got %q", string(subsBytes))
	}
}
