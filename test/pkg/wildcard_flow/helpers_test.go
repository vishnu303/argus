package wildcard_flow_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/ingest"
	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/scan"
	"github.com/vishnu303/argus/pkg/scope"
	"github.com/vishnu303/argus/pkg/wildcard_flow"
)

func TestPathKeyAndROIScore(t *testing.T) {
	// 1. Test pathKey
	pathTests := []struct {
		url      string
		expected string
	}{
		{"http://example.com/api/v1/user?id=123&token=abc", "http://example.com/api/v1/user"},
		// Path case is preserved (only scheme+host lowercased) so dynamic
		// routes with case-sensitive segments are not collapsed wrongly.
		{"HTTPS://EXAMPLE.COM/PATH/", "https://example.com/PATH/"},
		{"malformed_url", "malformed_url"},
	}
	for _, tc := range pathTests {
		got := wildcard_flow.PathKey(tc.url)
		if got != tc.expected {
			t.Errorf("PathKey(%q) = %q; want %q", tc.url, got, tc.expected)
		}
	}

	// 2. Test urlROIScore
	score1 := wildcard_flow.URLROIScore("http://example.com/api/v1/user")
	score2 := wildcard_flow.URLROIScore("http://example.com/api/v1/user?id=123")
	score3 := wildcard_flow.URLROIScore("http://example.com/api/v1/user?id=123&redirect=http://other.com")

	if score2 <= score1 {
		t.Errorf("expected score with query param (%d) to be higher than without (%d)", score2, score1)
	}
	if score3 <= score2 {
		t.Errorf("expected score with interesting param name (%d) to be higher than standard param name (%d)", score3, score2)
	}

	// Interesting params count even when their value is empty (?debug=).
	scoreEmptyVal := wildcard_flow.URLROIScore("http://example.com/api/v1/user?debug=")
	if scoreEmptyVal <= score1 {
		t.Errorf("expected score with empty-value interesting param (%d) to be higher than without (%d)", scoreEmptyVal, score1)
	}
}

func TestConvertX8ToURLs(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "x8_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	x8JSONPath := filepath.Join(tmpDir, "x8.json")
	outputPath := filepath.Join(tmpDir, "output.txt")

	// Create dummy x8 output
	results := []wildcard_flow.X8Result{
		{
			URL: "http://example.com/api",
			FoundParams: []wildcard_flow.X8FoundParameter{
				{Name: "debug"},
				{Name: "admin"},
			},
		},
		{
			URL: "http://example.com/search?q=1",
			FoundParams: []wildcard_flow.X8FoundParameter{
				{Name: "page"},
			},
		},
		{
			URL:         "http://example.com/empty",
			FoundParams: nil,
		},
	}
	data, _ := json.Marshal(results)
	_ = os.WriteFile(x8JSONPath, data, 0644)

	count := wildcard_flow.ConvertX8ToURLs(x8JSONPath, outputPath)
	if count != 2 {
		t.Errorf("expected 2 URLs converted, got %d", count)
	}

	content, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines in output, got %d", len(lines))
	}

	if !strings.Contains(lines[0], "http://example.com/api?debug=1&admin=1") && !strings.Contains(lines[0], "admin=1&debug=1") {
		t.Errorf("unexpected line 1: %q", lines[0])
	}
	if lines[1] != "http://example.com/search?q=1&page=1" {
		t.Errorf("unexpected line 2: %q", lines[1])
	}
}

func TestCollectScopedURLs(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "collect_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	inputPath := filepath.Join(tmpDir, "urls.txt")
	outputPath := filepath.Join(tmpDir, "scoped_urls.txt")

	// Write dummy URLs
	urls := []string{
		"http://example.com/path?param=value",
		"http://example.com/path?redirect=http://evil.com",
		"http://sub.example.com/search?q=1",
		"http://example.com/static.png?q=1",
		"http://googleapis.com/path?q=1",
		"http://otherdomain.com/another?param=1",
	}
	_ = os.WriteFile(inputPath, []byte(strings.Join(urls, "\n")+"\n"), 0644)

	c := &wildcard_flow.Ctx{}
	c.RunConfig.Domain = "example.com"

	// Test Bounded (maxURLs = 2): out-of-scope otherdomain.com must be excluded,
	// while the two distinct in-scope paths survive.
	count := wildcard_flow.CollectScopedURLs(c, inputPath, outputPath, 2)
	if count != 2 {
		t.Errorf("expected 2 scoped URLs, got %d", count)
	}

	content, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 output URLs, got %v", lines)
	}

	if strings.Contains(string(content), "otherdomain.com") {
		t.Errorf("expected out-of-scope otherdomain.com to be excluded: %q", string(content))
	}
	if !strings.Contains(string(content), "redirect=http://evil.com") {
		t.Errorf("expected output to contain higher-scoring URL: %q", string(content))
	}
}

func TestSafeStateHelpers(t *testing.T) {
	c := &wildcard_flow.Ctx{}
	// Since State and StateMgr are nil, safe helpers should not panic
	c.MarkStepFailedSafe("test_step", nil)
	c.MarkStepCompleteSafe("test_step")
	c.MarkStepCompleteIfNoFailure("test_step")

	skipped, cancelled := c.ResumeOrSkip("test_step", "Testing Safe Helpers")
	if skipped || cancelled {
		t.Error("expected ResumeOrSkip to return false, false when state is nil")
	}
}

func BenchmarkPathKey(b *testing.B) {
	url := "http://example.com/api/v1/user?id=123&token=abc"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = wildcard_flow.PathKey(url)
	}
}

func BenchmarkURLROIScore(b *testing.B) {
	url := "http://example.com/api/v1/user?id=123&redirect=http://other.com"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = wildcard_flow.URLROIScore(url)
	}
}

func TestScopeFilterAfterMerges(t *testing.T) {
	tempDir := t.TempDir()
	subsFile := filepath.Join(tempDir, "consolidated_subs.txt")

	content := "in.example.com\nout.example.com\n"
	if err := os.WriteFile(subsFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write subs file: %v", err)
	}

	scopeCfg := &config.ScopeConfig{
		InScope:    []string{`^.*\.example\.com$`},
		OutOfScope: []string{`^out\.example\.com$`},
	}
	scFilter, err := scope.New(scopeCfg)
	if err != nil {
		t.Fatalf("failed to create scope filter: %v", err)
	}

	c := &wildcard_flow.Ctx{
		ScopeFilter: scFilter,
	}

	c.FilterSubsToScope(subsFile)

	data, err := os.ReadFile(subsFile)
	if err != nil {
		t.Fatalf("failed to read filtered subs file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")

	if len(lines) != 1 {
		t.Fatalf("expected 1 line after scope filtering, got %d: %v", len(lines), lines)
	}
	if lines[0] != "in.example.com" {
		t.Errorf("expected 'in.example.com', got %q", lines[0])
	}
}

func TestPurgeUnconsolidatedSubdomains(t *testing.T) {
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

	_ = database.AddSubdomains(scanRecord.ID, []string{"in.example.com", "out.example.com"}, "subfinder")

	subs, _ := database.GetSubdomains(scanRecord.ID)
	if len(subs) != 2 {
		t.Fatalf("expected 2 subdomains initially, got %d", len(subs))
	}

	consolidatedFile := filepath.Join(tempDir, "consolidated.txt")
	_ = os.WriteFile(consolidatedFile, []byte("in.example.com\n"), 0644)

	deleted, err := ingest.SyncSubdomainsWithConsolidated(scanRecord.ID, consolidatedFile)
	if err != nil {
		t.Fatalf("failed to sync consolidated subdomains: %v", err)
	}
	if deleted != 1 {
		t.Errorf("expected 1 deleted out-of-scope subdomain, got %d", deleted)
	}

	subsAfter, _ := database.GetSubdomains(scanRecord.ID)
	if len(subsAfter) != 1 {
		t.Fatalf("expected 1 subdomain after purge, got %d", len(subsAfter))
	}
	if subsAfter[0].Domain != "in.example.com" {
		t.Errorf("expected 'in.example.com' to remain, got %q", subsAfter[0].Domain)
	}
}

// TestMarkStepFailedSafe_CancellationNotFailure verifies that a parent
// context cancellation (Ctrl-C) never records the step as failed — the step
// must stay incomplete so resume re-runs it instead of skipping it.
func TestMarkStepFailedSafe_CancellationNotFailure(t *testing.T) {
	paths.ResetForTest()
	tempDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tempDir)
	_ = paths.Init()

	stateMgr := scan.NewManager(paths.StateDir())
	state, err := stateMgr.CreateState(456, "example.com", "wildcard", tempDir, len(scan.WildcardSteps), nil)
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}

	// Cancelled context: failure marking must be suppressed.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		GoCtx:     ctx,
		StateMgr:  stateMgr,
		State:     state,
	}
	c.MarkStepFailedSafe("passive_enum", errors.New("context canceled"))
	if state.IsStepFailed("passive_enum") {
		t.Error("expected cancelled step NOT to be marked failed")
	}
	if state.IsStepCompleted("passive_enum") {
		t.Error("expected cancelled step to remain incomplete")
	}

	// Control: live context still records genuine failures.
	c2 := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		GoCtx:     context.Background(),
		StateMgr:  stateMgr,
		State:     state,
	}
	c2.MarkStepFailedSafe("active_enum", errors.New("tool crashed"))
	if !state.IsStepFailed("active_enum") {
		t.Error("expected genuine failure to be recorded when not cancelled")
	}
}

func TestHostInScope_DefaultDomainContainmentAndOutOfScope(t *testing.T) {
	scFilter, err := scope.New(&config.ScopeConfig{
		OutOfScope: []string{`excluded\.example\.com`},
	})
	if err != nil {
		t.Fatalf("scope.New: %v", err)
	}

	c := &wildcard_flow.Ctx{
		RunConfig:   wildcard_flow.RunConfig{Domain: "example.com"},
		ScopeFilter: scFilter,
	}
	if !c.HostInScope("example.com") || !c.HostInScope("api.example.com") {
		t.Error("expected domain and subdomain to be in scope")
	}
	if c.HostInScope("otherdomain.com") || c.HostInScope("evil-example.com") {
		t.Error("expected unrelated domain to be rejected when in_scope is omitted")
	}
	if c.HostInScope("excluded.example.com") {
		t.Error("expected out_of_scope subdomain to be rejected")
	}
}

func TestMarkStepComplete_CancelledNeverMarksComplete(t *testing.T) {
	paths.ResetForTest()
	tempDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tempDir)
	_ = paths.Init()

	stateMgr := scan.NewManager(paths.StateDir())
	state, err := stateMgr.CreateState(789, "example.com", "wildcard", tempDir, len(scan.WildcardSteps), nil)
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		GoCtx:     ctx,
		StateMgr:  stateMgr,
		State:     state,
	}

	c.MarkStepCompleteIfNoFailure("passive_enum")
	c.MarkStepCompleteSafe("active_enum")
	if state.IsStepCompleted("passive_enum") || state.IsStepCompleted("active_enum") {
		t.Error("expected cancelled context never to mark steps complete")
	}
}

func TestMarkStepCompleteIfNoFailure_ClearsHistoricalFailureOnResume(t *testing.T) {
	paths.ResetForTest()
	tempDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tempDir)
	_ = paths.Init()

	stateMgr := scan.NewManager(paths.StateDir())
	state, err := stateMgr.CreateState(888, "example.com", "wildcard", tempDir, len(scan.WildcardSteps), nil)
	if err != nil {
		t.Fatalf("CreateState: %v", err)
	}

	// Simulate Run 1 failing vuln_scanning.
	if err := stateMgr.MarkStepFailed(state, "vuln_scanning", errors.New("run1 failure")); err != nil {
		t.Fatalf("MarkStepFailed: %v", err)
	}

	// Same run where markStepFailedSafe recorded a failure must NOT mark complete.
	cRun1 := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		GoCtx:     context.Background(),
		StateMgr:  stateMgr,
		State:     state,
	}
	cRun1.MarkStepFailedSafe("vuln_scanning", errors.New("still failing"))
	cRun1.MarkStepCompleteIfNoFailure("vuln_scanning")
	if state.IsStepCompleted("vuln_scanning") {
		t.Fatal("same-run failed step should not be marked completed")
	}

	// Run 2 (fresh Ctx with historical FailedSteps loaded) succeeds cleanly or skips.
	cRun2 := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		GoCtx:     context.Background(),
		StateMgr:  stateMgr,
		State:     state,
	}
	cRun2.MarkStepCompleteIfNoFailure("vuln_scanning")
	if !state.IsStepCompleted("vuln_scanning") {
		t.Fatal("expected resumed step without failure in current run to mark complete")
	}
	if state.IsStepFailed("vuln_scanning") {
		t.Fatal("expected historical failure record to be cleared after completion on resume")
	}
}

func TestParseX8ResultsPreservesMethodsAndMergesParams(t *testing.T) {
	raw := `[
		{"method":"GET","url":"https://example.com/api","found_params":[{"name":"a"}]},
		{"method":"GET","url":"https://example.com/api","found_params":[{"name":"b"}]},
		{"method":"POST","url":"https://example.com/api","found_params":[{"name":"c"}]}
	]`
	got := wildcard_flow.ParseX8Results([]byte(raw))
	if len(got) != 2 {
		t.Fatalf("expected 2 merged entries (GET and POST), got %d: %+v", len(got), got)
	}
	if got[0].Method != "GET" || len(got[0].FoundParams) != 2 {
		t.Errorf("expected merged GET params [a, b], got %+v", got[0])
	}
	if got[1].Method != "POST" || len(got[1].FoundParams) != 1 || got[1].FoundParams[0].Name != "c" {
		t.Errorf("expected preserved POST param [c], got %+v", got[1])
	}
}

func TestExtractSubdomainsFromJS_CaseInsensitiveAndAllowedPorts(t *testing.T) {
	subs := wildcard_flow.ExtractSubdomainsFromJS(`fetch("https://API.EXAMPLE.COM/v1")`, "example.com")
	if len(subs) != 1 || subs[0] != "api.example.com" {
		t.Errorf("expected uppercase JS subdomain extracted as lowercase, got %v", subs)
	}

	tmpDir := t.TempDir()
	inFile := filepath.Join(tmpDir, "urls.txt")
	outFile := filepath.Join(tmpDir, "out.txt")
	_ = os.WriteFile(inFile, []byte("http://example.com/a?id=1\nhttps://example.com/b?id=2\n"), 0644)

	scFilter, err := scope.New(&config.ScopeConfig{AllowedPorts: []int{443}})
	if err != nil {
		t.Fatal(err)
	}
	c := &wildcard_flow.Ctx{
		RunConfig:   wildcard_flow.RunConfig{Domain: "example.com"},
		ScopeFilter: scFilter,
	}
	count := wildcard_flow.CollectScopedURLs(c, inFile, outFile, 10)
	if count != 1 {
		t.Fatalf("expected only port-443 https URL allowed, got count=%d", count)
	}
	outBytes, _ := os.ReadFile(outFile)
	if strings.Contains(string(outBytes), "http://") || !strings.Contains(string(outBytes), "https://") {
		t.Errorf("unexpected AllowedPorts output: %q", string(outBytes))
	}
}

func TestURLSignatureKey_PreservesDistinctParamNames(t *testing.T) {
	sigQ1 := wildcard_flow.URLSignatureKey("https://app.example.com/search?q=one&sort=asc")
	sigQ2 := wildcard_flow.URLSignatureKey("https://app.example.com/search?q=two&sort=desc")
	sigFilter := wildcard_flow.URLSignatureKey("https://app.example.com/search?filter=admin")

	if sigQ1 != sigQ2 {
		t.Errorf("expected same signature for identical param names, got %q vs %q", sigQ1, sigQ2)
	}
	if sigQ1 == sigFilter {
		t.Errorf("expected distinct signatures for different param names, both gave %q", sigQ1)
	}
	if wildcard_flow.PathKey("https://app.example.com/search?q=1") != wildcard_flow.PathKey("https://app.example.com/search?filter=2") {
		t.Error("expected legacy PathKey to remain path-based")
	}
}

func TestExtractUncoverTargets(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.UncoverURLsOut), 0755)
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{
			Domain: "example.com",
			Cfg:    config.DefaultConfig(),
		},
		F: files,
	}

	uncoverFile := filepath.Join(tmpDir, "uncover.json")
	_ = os.WriteFile(uncoverFile, []byte(`{"host":"new.example.com","ip":"10.0.0.5","port":8443,"url":"https://new.example.com:8443/panel"}`+"\n"), 0644)

	if nURLs := wildcard_flow.ExtractUncoverURLs(uncoverFile, files.UncoverURLsOut, "example.com", c); nURLs != 1 {
		t.Errorf("expected 1 uncover URL extracted, got %d", nURLs)
	}
	ips, hostPorts := wildcard_flow.ExtractUncoverNaabuTargets(uncoverFile, c)
	if !slices.Contains(ips, "10.0.0.5") || !slices.Contains(hostPorts, "new.example.com:8443") {
		t.Errorf("unexpected uncover naabu targets: ips=%v hostPorts=%v", ips, hostPorts)
	}
}

func TestBareIPScopeFilteringAndURLSchemes(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.HttpxLiveHosts), 0755)

	scFilter, err := scope.New(&config.ScopeConfig{
		ExcludeIPs: []string{"127.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("scope.New: %v", err)
	}

	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{
			Domain: "example.com",
			Cfg:    config.DefaultConfig(),
		},
		ScopeFilter: scFilter,
		F:           files,
	}

	// 1. urlInScope rejects non-HTTP/HTTPS schemes even when AllowedPorts is empty.
	ftpURL, _ := url.Parse("ftp://example.com/archive.tar.gz")
	if c.URLInScope(ftpURL) {
		t.Error("expected ftp:// URL to be rejected by URLInScope")
	}
	httpURL, _ := url.Parse("https://sub.example.com/api")
	if !c.URLInScope(httpURL) {
		t.Error("expected https://sub.example.com URL to pass URLInScope")
	}

	// 2. Uncover filtering retains allowed bare IPs while dropping excluded IPs and out-of-scope hosts.
	uncoverFile := filepath.Join(tmpDir, "uncover_bare.json")
	uncoverLines := []string{
		`{"ip":"203.0.113.5","port":8443}`,
		`{"ip":"127.0.0.1","port":8080}`,
		`{"host":"evil.com","ip":"203.0.113.9","port":443}`,
	}
	_ = os.WriteFile(uncoverFile, []byte(strings.Join(uncoverLines, "\n")+"\n"), 0644)

	scopedUncover, cleanupUncover, fErr := c.FilterUncoverFileToScope(uncoverFile)
	if fErr != nil {
		t.Fatalf("FilterUncoverFileToScope: %v", fErr)
	}
	defer cleanupUncover()
	gotUncover, _ := os.ReadFile(scopedUncover)
	if !strings.Contains(string(gotUncover), "203.0.113.5") ||
		strings.Contains(string(gotUncover), "127.0.0.1") ||
		strings.Contains(string(gotUncover), "evil.com") {
		t.Errorf("unexpected scoped uncover lines: %q", string(gotUncover))
	}

	ips, hostPorts := wildcard_flow.ExtractUncoverNaabuTargets(uncoverFile, c)
	if !slices.Contains(ips, "203.0.113.5") || slices.Contains(ips, "127.0.0.1") || slices.Contains(ips, "203.0.113.9") {
		t.Errorf("unexpected uncover naabu IPs: %v", ips)
	}
	if !slices.Contains(hostPorts, "203.0.113.5:8443") || slices.Contains(hostPorts, "evil.com:443") {
		t.Errorf("unexpected uncover naabu host:ports: %v", hostPorts)
	}

	// 3. Naabu in-place filter keeps allowed bare IP:port and drops excluded IPs/other domains.
	_ = os.WriteFile(files.NaabuOut, []byte("203.0.113.5:8443\n127.0.0.1:80\nevil.com:443\n"), 0644)
	c.FilterNaabuFileInPlace(files.NaabuOut)
	naabuBytes, _ := os.ReadFile(files.NaabuOut)
	if strings.TrimSpace(string(naabuBytes)) != "203.0.113.5:8443" {
		t.Errorf("expected only allowed bare IP:port in naabu_out, got %q", string(naabuBytes))
	}

	// 4. Stale HttpxLiveOrigins is cleared when reprobe produces zero live targets.
	_ = os.WriteFile(files.HttpxLiveOrigins, []byte("https://stale.example.com\n"), 0644)
	_ = os.WriteFile(files.HttpxOut, []byte(""), 0644)
	if got := wildcard_flow.CollectLiveHostTargetsFromHttpx(c, files.HttpxOut, files.HttpxLiveHosts); got != 0 {
		t.Fatalf("expected 0 live hosts, got %d", got)
	}
	origBytes, _ := os.ReadFile(files.HttpxLiveOrigins)
	if len(strings.TrimSpace(string(origBytes))) != 0 {
		t.Errorf("expected stale HttpxLiveOrigins cleared, got %q", string(origBytes))
	}
}
