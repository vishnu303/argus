package wildcard_flow_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/runner"
	"github.com/vishnu303/argus/pkg/scan"
	"github.com/vishnu303/argus/pkg/scope"
	"github.com/vishnu303/argus/pkg/tools"
	"github.com/vishnu303/argus/pkg/wildcard_flow"
	"github.com/vishnu303/argus/test/pkg/runner/runnerfaketest"
)

func TestPrepareNaabuInputAndExpandIPs(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	if err := os.MkdirAll(filepath.Dir(files.DnsxOut), 0755); err != nil {
		t.Fatal(err)
	}

	// ConsolidatedSubs has an unresolved host ("dead.example.com") that should NOT be scanned.
	if err := os.WriteFile(files.ConsolidatedSubs, []byte("a.example.com\nb.example.com\ndead.example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// a and b resolve to the same IP 1.2.3.4; naabu should receive 1.2.3.4 once.
	dnsxJSON := `{"host":"a.example.com","a":["1.2.3.4"]}` + "\n" +
		`{"host":"b.example.com","a":["1.2.3.4"]}` + "\n"
	if err := os.WriteFile(files.DnsxOut, []byte(dnsxJSON), 0644); err != nil {
		t.Fatal(err)
	}

	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		F:         files,
	}

	inPath, ipToHosts, count := wildcard_flow.PrepareNaabuInput(c)
	if inPath != files.NaabuInput {
		t.Fatalf("expected naabu input %q, got %q", files.NaabuInput, inPath)
	}
	if count != 1 {
		t.Fatalf("expected 1 unique IP target, got %d", count)
	}
	inBytes, _ := os.ReadFile(inPath)
	if strings.TrimSpace(string(inBytes)) != "1.2.3.4" {
		t.Fatalf("expected naabu_input.txt to contain 1.2.3.4, got %q", string(inBytes))
	}

	// Simulate naabu output on IP:port and verify expansion back to virtual hosts.
	if err := os.WriteFile(files.NaabuOut, []byte("1.2.3.4:8080\n"), 0644); err != nil {
		t.Fatal(err)
	}
	wildcard_flow.ExpandNaabuIPsToHosts(files.NaabuOut, ipToHosts)

	expanded, _ := os.ReadFile(files.NaabuOut)
	got := strings.TrimSpace(string(expanded))
	if !strings.Contains(got, "a.example.com:8080") || !strings.Contains(got, "b.example.com:8080") {
		t.Errorf("expected expanded host:port entries, got %q", got)
	}
	if strings.Contains(got, "1.2.3.4:8080") {
		t.Errorf("expected IP:port to be replaced with host:port mappings, got %q", got)
	}
}

func TestPrepareHttpxInput_OnlyResolvedPlusNaabu(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	if err := os.MkdirAll(filepath.Dir(files.HttpxInput), 0755); err != nil {
		t.Fatal(err)
	}

	_ = os.WriteFile(files.ConsolidatedSubs, []byte("live.example.com\ndead.example.com\n"), 0644)
	_ = os.WriteFile(files.DnsxOut, []byte(`{"host":"live.example.com","a":["1.2.3.4"]}`+"\n"), 0644)
	_ = os.WriteFile(files.ShufflednsOut, []byte("brute.example.com\n"), 0644)
	_ = os.WriteFile(files.NaabuOut, []byte("live.example.com:8443\n"), 0644)

	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		F:         files,
	}
	if err := wildcard_flow.PrepareHttpxInput(c); err != nil {
		t.Fatalf("PrepareHttpxInput: %v", err)
	}

	data, _ := os.ReadFile(files.HttpxInput)
	got := string(data)
	for _, want := range []string{"live.example.com", "brute.example.com", "live.example.com:8443"} {
		if !strings.Contains(got, want) {
			t.Errorf("expected %q in httpx_input.txt, got %q", want, got)
		}
	}
	if strings.Contains(got, "dead.example.com") {
		t.Errorf("unresolved dead.example.com should not be probed by httpx: %q", got)
	}
}

func TestBuildDNSPermutations(t *testing.T) {
	existing := []string{"example.com", "app1.example.com", "dev-app1.example.com"}
	perms := wildcard_flow.BuildDNSPermutations(existing, "example.com", 500)
	if len(perms) == 0 {
		t.Fatal("expected non-empty DNS permutations")
	}
	if slices.Contains(perms, "dev-app1.example.com") {
		t.Errorf("did not expect already-known subdomain dev-app1.example.com in permutations: %v", perms)
	}
	if !slices.Contains(perms, "app2.example.com") {
		t.Errorf("expected numeric neighbor app2.example.com in permutations, got %v", perms)
	}
}

func TestHarvestHttpxFQDNsAndPrepareTlsxInput(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.HttpxOut), 0755)
	_ = os.MkdirAll(filepath.Dir(files.ConsolidatedSubs), 0755)
	_ = os.MkdirAll(filepath.Dir(files.NaabuOut), 0755)

	_ = os.WriteFile(files.ConsolidatedSubs, []byte("app.example.com\n"), 0644)
	_ = os.WriteFile(files.HttpxLiveHosts, []byte("https://app.example.com:8443\n"), 0644)
	_ = os.WriteFile(files.NaabuOut, []byte("app.example.com:9443\napp.example.com:80\n"), 0644)
	_ = os.WriteFile(files.HttpxOut, []byte(`{"url":"https://app.example.com","efqdn":["csp.example.com"],"header":{"Content-Security-Policy":"default-src https://auth.example.com"}}`+"\n"), 0644)

	cfg := config.DefaultConfig()
	tb := tools.New(&runnerfaketest.DummyRunner{}, &cfg.Tools)
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{
			Domain: "example.com",
			Cfg:    cfg,
		},
		GoCtx: context.Background(),
		Tb:    tb,
		F:     files,
	}

	tlsxIn := wildcard_flow.PrepareTlsxInput(c)
	tlsxTargets := readLines(t, tlsxIn)
	if !slices.Contains(tlsxTargets, "app.example.com:8443") || !slices.Contains(tlsxTargets, "app.example.com:9443") {
		t.Errorf("expected live host:port and TLS naabu port in tlsx input, got %v", tlsxTargets)
	}

	wildcard_flow.HarvestHttpxFQDNsAndHeaders(c)
	subs := readLines(t, files.ConsolidatedSubs)
	if !slices.Contains(subs, "csp.example.com") || !slices.Contains(subs, "auth.example.com") {
		t.Errorf("expected efqdn/CSP subdomains merged into ConsolidatedSubs, got %v", subs)
	}
}

func TestExtractDnsxIPsBeyondIndexZero(t *testing.T) {
	tmpDir := t.TempDir()
	dnsxPath := filepath.Join(tmpDir, "dnsx.json")
	_ = os.WriteFile(dnsxPath, []byte(`{"host":"app.example.com","a":["127.0.0.1","203.0.113.25"]}`+"\n"), 0644)

	scFilter, err := scope.New(&config.ScopeConfig{
		ExcludeIPs: []string{"127.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("scope.New: %v", err)
	}
	c := &wildcard_flow.Ctx{
		RunConfig:   wildcard_flow.RunConfig{Domain: "example.com"},
		ScopeFilter: scFilter,
	}

	ips, _ := wildcard_flow.ExtractDnsxIPsAndEmbeddedSubs(c, dnsxPath)
	if ips["app.example.com"] != "203.0.113.25" {
		t.Errorf("expected allowed fallback IP 203.0.113.25, got %q", ips["app.example.com"])
	}
}

type failingShufflednsRunner struct{}

func (r *failingShufflednsRunner) Run(ctx context.Context, cmd string, args []string, opts ...runner.Option) (string, error) {
	for i, a := range args {
		if a == "-o" && i+1 < len(args) {
			_ = os.WriteFile(args[i+1], []byte("unscoped.other.com\n"), 0644)
		}
	}
	return "", errors.New("shuffledns failed")
}

func TestStepDNSBruteforce_FailureDoesNotPersistToDB(t *testing.T) {
	paths.ResetForTest()
	tmpDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tmpDir)
	_ = paths.Init()

	if err := database.Initialize(filepath.Join(tmpDir, "brute.db")); err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	scanRec, err := database.CreateScan("example.com", "wildcard", tmpDir, "{}")
	if err != nil {
		t.Fatal(err)
	}
	stateMgr := scan.NewManager(paths.StateDir())
	state, err := stateMgr.CreateState(scanRec.ID, "example.com", "wildcard", tmpDir, len(scan.WildcardSteps), nil)
	if err != nil {
		t.Fatal(err)
	}

	wl := filepath.Join(tmpDir, "dns_words.txt")
	_ = os.WriteFile(wl, []byte("api\n"), 0644)

	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.ShufflednsOut), 0755)
	cfg := config.DefaultConfig()
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{
			Domain:          "example.com",
			DNSWordlistPath: wl,
			Cfg:             cfg,
		},
		GoCtx:    context.Background(),
		ScanID:   scanRec.ID,
		StateMgr: stateMgr,
		State:    state,
		F:        files,
		Tb:       tools.New(&failingShufflednsRunner{}, &cfg.Tools),
	}

	wildcard_flow.StepDNSBruteforce(c)

	subs, err := database.GetSubdomains(scanRec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(subs) != 0 {
		t.Errorf("expected 0 DB subdomains persisted after ShuffleDNS failure, got %d (%+v)", len(subs), subs)
	}
}

type countToolCallsRunner struct {
	cmds []string
}

func (r *countToolCallsRunner) Run(ctx context.Context, cmd string, args []string, opts ...runner.Option) (string, error) {
	r.cmds = append(r.cmds, cmd)
	return "", errors.New("tool should not be invoked on empty input")
}

func TestEmptyInputValidationStepsSkipCleanly(t *testing.T) {
	paths.ResetForTest()
	tmpDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tmpDir)
	_ = paths.Init()

	stateMgr := scan.NewManager(paths.StateDir())
	state, err := stateMgr.CreateState(777, "example.com", "wildcard", tmpDir, len(scan.WildcardSteps), nil)
	if err != nil {
		t.Fatal(err)
	}

	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.HttpxInput), 0755)
	_ = os.WriteFile(files.ConsolidatedSubs, []byte(""), 0644)

	cr := &countToolCallsRunner{}
	cfg := config.DefaultConfig()
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com", Cfg: cfg},
		GoCtx:     context.Background(),
		StateMgr:  stateMgr,
		State:     state,
		F:         files,
		Tb:        tools.New(cr, &cfg.Tools),
	}

	wildcard_flow.StepPortScanning(c)
	wildcard_flow.StepHTTPProbing(c)

	if len(cr.cmds) != 0 {
		t.Errorf("expected no external commands launched on empty inputs, got %v", cr.cmds)
	}
	if !state.IsStepCompleted("port_scanning") || !state.IsStepCompleted("http_probing") {
		t.Error("expected empty-input port_scanning and http_probing to mark complete without failing")
	}
}

type skipDnsxRunner struct {
	skipCh  chan struct{}
	dnsxOut string
	inputs  []string
}

func (r *skipDnsxRunner) Run(ctx context.Context, cmd string, args []string, opts ...runner.Option) (string, error) {
	if cmd == "dnsx" {
		for i, a := range args {
			if a == "-l" && i+1 < len(args) {
				r.inputs = append(r.inputs, filepath.Base(args[i+1]))
			}
			if a == "-o" && i+1 < len(args) {
				_ = os.WriteFile(args[i+1], []byte(`{"host":"app1.example.com","a":["1.2.3.4"]}`+"\n"), 0644)
			}
		}
		if len(r.inputs) == 1 && r.skipCh != nil {
			r.skipCh <- struct{}{}
			<-ctx.Done()
			return "", ctx.Err()
		}
	}
	return "", nil
}

func TestStepDNSConsolidation_SkipsPermutationsWhenDnsxSkipped(t *testing.T) {
	paths.ResetForTest()
	tmpDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tmpDir)
	_ = paths.Init()

	stateMgr := scan.NewManager(paths.StateDir())
	state, _ := stateMgr.CreateState(778, "example.com", "wildcard", tmpDir, len(scan.WildcardSteps), nil)

	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.ConsolidatedSubs), 0755)
	_ = os.WriteFile(files.SubfinderOut, []byte("app1.example.com\n"), 0644)

	skipCh := make(chan struct{}, 1)
	sr := &skipDnsxRunner{skipCh: skipCh, dnsxOut: files.DnsxOut}
	cfg := config.DefaultConfig()
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com", Cfg: cfg},
		GoCtx:     context.Background(),
		SkipChan:  skipCh,
		StateMgr:  stateMgr,
		State:     state,
		F:         files,
		Tb:        tools.New(sr, &cfg.Tools),
	}

	wildcard_flow.StepDNSConsolidation(c)
	if len(sr.inputs) != 1 {
		t.Errorf("expected dnsx to run only once (no permutation pass after skip), got inputs=%v", sr.inputs)
	}
}

type skipShufflednsRunner struct {
	skipCh chan struct{}
	calls  int
}

func (r *skipShufflednsRunner) Run(ctx context.Context, cmd string, args []string, opts ...runner.Option) (string, error) {
	if cmd == "shuffledns" {
		r.calls++
		for i, a := range args {
			if a == "-o" && i+1 < len(args) {
				_ = os.WriteFile(args[i+1], []byte("a.sub.example.com\nb.sub.example.com\n"), 0644)
			}
		}
		if r.calls == 1 && r.skipCh != nil {
			r.skipCh <- struct{}{}
			<-ctx.Done()
			return "", ctx.Err()
		}
	}
	return "", nil
}

func TestStepDNSBruteforce_SkipSkipsSubzoneBruteforceAndClearsStaleFiles(t *testing.T) {
	paths.ResetForTest()
	tmpDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tmpDir)
	_ = paths.Init()

	stateMgr := scan.NewManager(paths.StateDir())
	state, err := stateMgr.CreateState(779, "example.com", "wildcard", tmpDir, len(scan.WildcardSteps), nil)
	if err != nil {
		t.Fatal(err)
	}

	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.ShufflednsOut), 0755)
	_ = os.WriteFile(files.ShufflednsOut, []byte("stale.example.com\n"), 0644)
	_ = os.WriteFile(files.ShufflednsDnsxOut, []byte(`{"host":"stale.example.com"}`+"\n"), 0644)

	cfg := config.DefaultConfig()
	cSkipFlag := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com", SkipShuffleDNS: true, Cfg: cfg},
		GoCtx:     context.Background(),
		StateMgr:  stateMgr,
		State:     state,
		F:         files,
	}
	wildcard_flow.StepDNSBruteforce(cSkipFlag)
	for _, f := range []string{files.ShufflednsOut, files.ShufflednsDnsxOut} {
		data, _ := os.ReadFile(f)
		if len(strings.TrimSpace(string(data))) != 0 {
			t.Errorf("expected stale %s cleared when --skip-shuffledns set, got %q", f, string(data))
		}
	}

	// Second run (fresh state): interactive 's' skip must not launch subzone brute-force.
	state2, _ := stateMgr.CreateState(780, "example.com", "wildcard", tmpDir, len(scan.WildcardSteps), nil)
	wl := filepath.Join(tmpDir, "dns_wl.txt")
	_ = os.WriteFile(wl, []byte("api\n"), 0644)
	_ = os.WriteFile(files.ConsolidatedSubs, []byte("a.sub.example.com\nb.sub.example.com\n"), 0644)

	skipCh := make(chan struct{}, 1)
	sr := &skipShufflednsRunner{skipCh: skipCh}
	cInteractive := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com", DNSWordlistPath: wl, Cfg: cfg},
		GoCtx:     context.Background(),
		SkipChan:  skipCh,
		StateMgr:  stateMgr,
		State:     state2,
		F:         files,
		Tb:        tools.New(sr, &cfg.Tools),
	}
	wildcard_flow.StepDNSBruteforce(cInteractive)
	if sr.calls != 1 {
		t.Errorf("expected shuffledns called once (no subzone brute-force after skip), got %d calls", sr.calls)
	}
}

type reprobeHttpxRunner struct {
	jsonLine string
}

func (r *reprobeHttpxRunner) Run(ctx context.Context, cmd string, args []string, opts ...runner.Option) (string, error) {
	if cmd == "httpx" {
		for i, a := range args {
			if a == "-o" && i+1 < len(args) {
				_ = os.WriteFile(args[i+1], []byte(r.jsonLine), 0644)
			}
		}
	}
	return "", nil
}

func TestReprobeSubdomainsWithHttpx_PreservesJSONLLineBoundary(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.HttpxOut), 0755)
	// Intentionally omit trailing newline in existing HttpxOut.
	if err := os.WriteFile(files.HttpxOut, []byte(`{"url":"https://one.example.com"}`), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultConfig()
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com", Cfg: cfg},
		GoCtx:     context.Background(),
		F:         files,
		Tb:        tools.New(&reprobeHttpxRunner{jsonLine: `{"url":"https://two.example.com"}` + "\n"}, &cfg.Tools),
	}

	inPath := filepath.Join(tmpDir, "reprobe.in")
	outPath := filepath.Join(tmpDir, "reprobe.json")
	livePath := filepath.Join(tmpDir, "reprobe.live")
	wildcard_flow.ReprobeSubdomainsWithHttpx(c, []string{"two.example.com"}, inPath, outPath, livePath, "test")

	data, err := os.ReadFile(files.HttpxOut)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 separate JSONL lines without concatenation, got %d (%q)", len(lines), string(data))
	}
}

func TestStepTLSAnalysis_SkipClearsStaleOutput(t *testing.T) {
	paths.ResetForTest()
	tmpDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tmpDir)
	_ = paths.Init()

	stateMgr := scan.NewManager(paths.StateDir())
	state, err := stateMgr.CreateState(781, "example.com", "wildcard", tmpDir, len(scan.WildcardSteps), nil)
	if err != nil {
		t.Fatal(err)
	}
	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.TlsxOut), 0755)
	_ = os.WriteFile(files.TlsxOut, []byte(`{"host":"stale.example.com"}`+"\n"), 0644)

	cfg := config.DefaultConfig()
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com", SkipTlsx: true, Cfg: cfg},
		GoCtx:     context.Background(),
		StateMgr:  stateMgr,
		State:     state,
		F:         files,
	}
	wildcard_flow.StepTLSAnalysis(c)
	data, _ := os.ReadFile(files.TlsxOut)
	if len(strings.TrimSpace(string(data))) != 0 {
		t.Errorf("expected stale tlsx output cleared when --skip-tlsx set, got %q", string(data))
	}
}
