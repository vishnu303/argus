package wildcard_flow_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/runner"
	"github.com/vishnu303/argus/pkg/tools"
	"github.com/vishnu303/argus/pkg/wildcard_flow"
)

func TestRankJSURLs(t *testing.T) {
	urls := []string{
		"https://example.com/random/page.js",
		"https://example.com/app.js",
		"https://example.com/_next/static/chunks/main.js",
		"https://example.com/assets/js/vendor.js",
	}

	ranked := wildcard_flow.RankJSURLs(urls)
	if len(ranked) != len(urls) {
		t.Fatalf("RankJSURLs returned %d urls, want %d", len(ranked), len(urls))
	}

	// app.js should be ranked first (Priority 1: +100)
	if ranked[0] != "https://example.com/app.js" {
		t.Errorf("expected app.js first, got %q", ranked[0])
	}

	// _next/static should be second (Priority 1: +100 via /_next/static/)
	if ranked[1] != "https://example.com/_next/static/chunks/main.js" {
		t.Errorf("expected _next/static second, got %q", ranked[1])
	}

	// assets/js should be third (Priority 2: +50)
	if ranked[2] != "https://example.com/assets/js/vendor.js" {
		t.Errorf("expected assets/js third, got %q", ranked[2])
	}

	// random/page.js should be last (Priority 4: +0)
	if ranked[3] != "https://example.com/random/page.js" {
		t.Errorf("expected random/page.js last, got %q", ranked[3])
	}
}

func TestExtractSubdomainsFromJS(t *testing.T) {
	content := `
		var api = "https://api.example.com/v1";
		var cdn = "https://cdn.example.com/assets";
		var staging = "https://staging.example.com";
		var external = "https://other.domain.com";
	`

	subs := wildcard_flow.ExtractSubdomainsFromJS(content, "example.com")

	found := make(map[string]bool)
	for _, s := range subs {
		found[s] = true
	}

	if !found["api.example.com"] {
		t.Error("expected api.example.com to be extracted")
	}
	if !found["cdn.example.com"] {
		t.Error("expected cdn.example.com to be extracted")
	}
	if !found["staging.example.com"] {
		t.Error("expected staging.example.com to be extracted")
	}
	if found["other.domain.com"] {
		t.Error("other.domain.com should not be extracted (different domain)")
	}
}

func TestConvertX8ToURLs_NoisyAndTruncatedJSON(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	validJSON := `[
		{"method": "GET", "url": "https://example.com/search", "found_params": [{"name": "q"}, {"name": "page"}]},
		{"method": "POST", "url": "https://example.com/api", "found_params": [{"name": "token"}]}
	]`

	t.Run("valid array parses", func(t *testing.T) {
		in := write("valid.json", validJSON)
		out := filepath.Join(dir, "valid_urls.txt")
		count := wildcard_flow.ConvertX8ToURLs(in, out)
		if count != 2 {
			t.Fatalf("expected 2 URLs, got %d", count)
		}
		data, _ := os.ReadFile(out)
		if !strings.Contains(string(data), "https://example.com/search?q=1&page=1") {
			t.Errorf("missing parameterized URL in output: %s", data)
		}
	})

	t.Run("concatenated JSONL with noise still parses", func(t *testing.T) {
		content := `{"method": "GET", "url": "https://example.com/a", "found_params": [{"name": "id"}]}
garbage line that is not json
{"method": "GET", "url": "https://example.com/b", "found_params": [{"name": "x"}]}`
		in := write("jsonl.json", content)
		out := filepath.Join(dir, "jsonl_urls.txt")
		count := wildcard_flow.ConvertX8ToURLs(in, out)
		if count != 2 {
			t.Fatalf("expected 2 URLs from JSONL, got %d", count)
		}
	})

	t.Run("truncated trailing line is skipped", func(t *testing.T) {
		content := `{"method": "GET", "url": "https://example.com/c", "found_params": [{"name": "z"}]}
{"method": "GET", "url": "https://example.com/d", "found_par`
		in := write("truncated.json", content)
		out := filepath.Join(dir, "truncated_urls.txt")
		count := wildcard_flow.ConvertX8ToURLs(in, out)
		if count != 1 {
			t.Fatalf("expected 1 URL from truncated file, got %d", count)
		}
	})

	t.Run("duplicate URLs are deduplicated", func(t *testing.T) {
		content := `{"method": "GET", "url": "https://example.com/dup", "found_params": [{"name": "a"}]}
{"method": "GET", "url": "https://example.com/dup", "found_params": [{"name": "b"}]}`
		in := write("dup.json", content)
		out := filepath.Join(dir, "dup_urls.txt")
		count := wildcard_flow.ConvertX8ToURLs(in, out)
		if count != 1 {
			t.Fatalf("expected 1 URL after dedup, got %d", count)
		}
	})

	t.Run("all-noise file yields zero", func(t *testing.T) {
		in := write("noise.json", "not json at all\nmore noise\n")
		out := filepath.Join(dir, "noise_urls.txt")
		count := wildcard_flow.ConvertX8ToURLs(in, out)
		if count != 0 {
			t.Fatalf("expected 0 URLs from noise file, got %d", count)
		}
	})
}

func TestJSAnalysisConfigDefaults(t *testing.T) {
	cfg := config.DefaultConfig()
	js := cfg.General.JSAnalysis

	if js.JSLimit != 5000 {
		t.Errorf("expected default JSLimit 5000, got %d", js.JSLimit)
	}
	if js.Threads != 15 {
		t.Errorf("expected default Threads 15, got %d", js.Threads)
	}
	if js.MaxFileMB != 15 {
		t.Errorf("expected default MaxFileMB 15, got %d", js.MaxFileMB)
	}
	if js.MapMaxMB != 20 {
		t.Errorf("expected default MapMaxMB 20, got %d", js.MapMaxMB)
	}
	if js.ValidateLimit != 50 {
		t.Errorf("expected default ValidateLimit 50, got %d", js.ValidateLimit)
	}
	if js.MaxTimeout != 120 {
		t.Errorf("expected default MaxTimeout 120, got %d", js.MaxTimeout)
	}
	if js.SkipValidation != false {
		t.Error("expected default SkipValidation false")
	}
}

type step16FakeRunner struct {
	jsonLines string
	err       error
}

func (f *step16FakeRunner) Run(ctx context.Context, cmd string, args []string, opts ...runner.Option) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	for i, a := range args {
		if a == "-o" && i+1 < len(args) {
			_ = os.WriteFile(args[i+1], []byte(f.jsonLines), 0644)
		}
	}
	return "", nil
}

func TestStep16URLConsolidation_JSONMetadataAndFallback(t *testing.T) {
	paths.ResetForTest()
	tempDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tempDir)
	_ = paths.Init()

	if err := database.Initialize(filepath.Join(tempDir, "step16.db")); err != nil {
		t.Fatalf("database.Initialize: %v", err)
	}
	defer database.Close()

	scanRec, err := database.CreateScan("example.com", "wildcard", tempDir, "{}")
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	files := wildcard_flow.NewFiles(tempDir)
	if err := os.MkdirAll(filepath.Dir(files.AllURLsRaw), 0755); err != nil {
		t.Fatal(err)
	}
	rawInput := "https://app.example.com/admin\nhttps://fallback.example.com/raw\n"
	if err := os.WriteFile(files.AllURLsRaw, []byte(rawInput), 0644); err != nil {
		t.Fatal(err)
	}

	// 1. Verified httpx JSONL stores real status codes/titles and filters off-scope URLs from AllURLsLive.
	fakeJSON := `{"url":"https://app.example.com/admin","status_code":200,"title":"Admin Panel","content_type":"text/html","tech":["Go"]}` + "\n" +
		`{"url":"https://evil.org/phish","status_code":200,"title":"Off Scope"}` + "\n"
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		GoCtx:     context.Background(),
		ScanID:    scanRec.ID,
		StartTime: time.Now().Add(-time.Minute),
		F:         files,
		Tb:        tools.New(&step16FakeRunner{jsonLines: fakeJSON}),
	}

	skipped, fallback := wildcard_flow.LiveCheckConsolidatedURLs(c)
	if skipped || fallback {
		t.Fatalf("expected clean live check, got skipped=%v fallback=%v", skipped, fallback)
	}
	plainBytes, err := os.ReadFile(files.AllURLsLive)
	if err != nil {
		t.Fatalf("read AllURLsLive: %v", err)
	}
	if strings.TrimSpace(string(plainBytes)) != "https://app.example.com/admin" {
		t.Fatalf("expected only scoped live URL in AllURLsLive, got %q", string(plainBytes))
	}
	wildcard_flow.PersistLiveURLs(c, skipped, fallback)

	liveRows, total, err := database.QueryURLsPage(scanRec.ID, true, "", 50, 0)
	if err != nil || total != 1 || liveRows[0].StatusCode != 200 || liveRows[0].Title != "Admin Panel" {
		t.Fatalf("expected verified status=200 URL in --live query, got total=%d rows=%+v err=%v", total, liveRows, err)
	}

	// 2. Fallback path copies raw URLs at status_code=0, so --live still excludes unverified fallback URLs.
	_ = os.Remove(files.AllURLsLive)
	_ = os.Remove(files.AllURLsLiveJSON)
	scanFallback, err := database.CreateScan("example.com", "wildcard", tempDir, "{}")
	if err != nil {
		t.Fatal(err)
	}
	cFallback := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		GoCtx:     context.Background(),
		ScanID:    scanFallback.ID,
		StartTime: time.Now().Add(-time.Minute),
		F:         files,
		Tb:        tools.New(&step16FakeRunner{err: os.ErrNotExist}),
	}
	skipped, fallback = wildcard_flow.LiveCheckConsolidatedURLs(cFallback)
	if !fallback || skipped {
		t.Fatalf("expected fallback=true skipped=false, got fallback=%v skipped=%v", fallback, skipped)
	}
	wildcard_flow.PersistLiveURLs(cFallback, skipped, fallback)

	allFallback, totalAll, err := database.QueryURLsPage(scanFallback.ID, false, "", 50, 0)
	if err != nil || totalAll != 2 || allFallback[0].StatusCode != 0 {
		t.Fatalf("expected 2 fallback URLs at status_code=0, got total=%d rows=%+v err=%v", totalAll, allFallback, err)
	}
	_, totalLiveFallback, err := database.QueryURLsPage(scanFallback.ID, true, "", 50, 0)
	if err != nil || totalLiveFallback != 0 {
		t.Fatalf("expected 0 URLs in --live query for unverified fallback, got total=%d err=%v", totalLiveFallback, err)
	}
}

type ffufWorkerFakeRunner struct {
	calls atomic.Int32
}

func (f *ffufWorkerFakeRunner) Run(ctx context.Context, cmd string, args []string, opts ...runner.Option) (string, error) {
	f.calls.Add(1)
	if cmd == "ffuf" {
		for i, a := range args {
			if a == "-o" && i+1 < len(args) {
				payload, _ := json.Marshal(map[string]any{
					"results": []map[string]any{
						{"url": "https://example.com/found", "status": http.StatusOK, "input": map[string]string{"FUZZ": "found"}},
					},
				})
				_ = os.WriteFile(args[i+1], payload, 0644)
			}
		}
	}
	return "", nil
}

func TestFuzzAllHostsWithFfuf_ConcurrentWorkers(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.FfufOut), 0755)

	wl := filepath.Join(tmpDir, "wl.txt")
	_ = os.WriteFile(wl, []byte("admin\n"), 0644)

	cfg := config.DefaultConfig()
	cfg.Tools.Ffuf.HostConcurrency = 3
	fr := &ffufWorkerFakeRunner{}

	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{
			Domain:       "example.com",
			WordlistPath: wl,
			Cfg:          cfg,
		},
		F:  files,
		Tb: tools.New(fr),
	}

	hosts := []string{"https://a.example.com", "https://b.example.com", "https://c.example.com", "https://d.example.com"}
	results, err := wildcard_flow.FuzzAllHostsWithFfufForTest(c, context.Background(), hosts)
	if err != nil {
		t.Fatalf("FuzzAllHostsWithFfufForTest: %v", err)
	}
	if len(results) != 4 || fr.calls.Load() != 4 {
		t.Errorf("expected 4 results and 4 ffuf runs across concurrent workers, got results=%d calls=%d", len(results), fr.calls.Load())
	}
}

func TestContentSelectors_BaseDirsX8BodyAndOpenRedirects(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.KatanaOut), 0755)

	_ = os.WriteFile(files.KatanaOut, []byte("https://app.example.com/admin/users\nhttps://app.example.com/logo.png\n"), 0644)
	_ = os.WriteFile(files.KatanaOut+".jsonl", []byte(`{"request":{"method":"POST","endpoint":"https://app.example.com/submit","body":"k=1","source":"form"}}`+"\n"), 0644)
	_ = os.WriteFile(files.X8Input, []byte("https://app.example.com/api/v1/login\nhttps://app.example.com/about\n"), 0644)
	_ = os.WriteFile(files.AllURLsRaw, []byte("https://app.example.com/sso?next=/dash\n"), 0644)

	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{
			Domain: "example.com",
			Cfg:    config.DefaultConfig(),
		},
		F: files,
	}

	dirs := wildcard_flow.CollectDiscoveredBaseDirs(c)
	if !slices.Contains(dirs["app.example.com"], "/admin/FUZZ") {
		t.Errorf("expected /admin/FUZZ in base dirs, got %v", dirs)
	}

	bodyTargets := wildcard_flow.CollectX8BodyTargets(c, 10)
	if !slices.Contains(bodyTargets, "https://app.example.com/submit") || !slices.Contains(bodyTargets, "https://app.example.com/api/v1/login") {
		t.Errorf("unexpected X8 body targets: %v", bodyTargets)
	}

	wildcard_flow.CollectPreRedirectOpenRedirectCandidates(c)
	redirLines := readLines(t, files.OpenRedirectCandidates)
	if !slices.Contains(redirLines, "https://app.example.com/sso?next=/dash") {
		t.Errorf("expected open redirect candidate, got %v", redirLines)
	}
}

func TestStepDirFuzzing_RetainsPartialFfufOnFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script stub requires WSL/Linux")
	}

	tmpDir := t.TempDir()
	binDir := filepath.Join(tmpDir, "bin")
	_ = os.MkdirAll(binDir, 0755)
	wordlist := filepath.Join(tmpDir, "words.txt")
	_ = os.WriteFile(wordlist, []byte("admin\nbackup\n"), 0644)

	stub := `#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then
    out="$2"
    shift 2
    continue
  fi
  shift
done
cat > "$out" << 'EOF'
{"results":[{"input":{"FUZZ":"admin"},"position":1,"status":200,"length":42,"url":"https://app.example.com/admin"}]}
EOF
exit 1
`
	_ = os.WriteFile(filepath.Join(binDir, "ffuf"), []byte(stub), 0755)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.HttpxLiveHosts), 0755)
	_ = os.MkdirAll(filepath.Dir(files.FfufOut), 0755)
	_ = os.WriteFile(files.HttpxLiveHosts, []byte("https://app.example.com\n"), 0644)

	cfg := config.DefaultConfig()
	cfg.Tools.Ffuf.BaseDirCap = 0
	cfg.Tools.Ffuf.Extensions = nil
	tb := tools.New(&runner.NativeRunner{MaxRetries: 0}, &cfg.Tools)

	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{
			Domain:       "example.com",
			WordlistPath: wordlist,
			Cfg:          cfg,
		},
		GoCtx: context.Background(),
		Tb:    tb,
		F:     files,
	}

	res := wildcard_flow.StepDirFuzzing(c)
	if res.Cancelled {
		t.Fatal("did not expect step to be cancelled")
	}

	disc := readLines(t, files.FfufDiscoveredURLs)
	if !slices.Contains(disc, "https://app.example.com/admin") {
		t.Errorf("expected partial ffuf result to be preserved, got %v", disc)
	}

	var parsed struct {
		Results []struct {
			URL string `json:"url"`
		} `json:"results"`
	}
	rawFfuf, err := os.ReadFile(files.FfufOut)
	if err != nil {
		t.Fatalf("ReadFile(FfufOut): %v", err)
	}
	if json.Unmarshal(rawFfuf, &parsed) != nil || len(parsed.Results) == 0 {
		t.Errorf("expected consolidated ffuf_out.json with partial results, got %q", string(rawFfuf))
	}
}
