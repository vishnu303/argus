package wildcard_flow_test

import (
	"context"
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
	"github.com/vishnu303/argus/pkg/tools"
	"github.com/vishnu303/argus/pkg/wildcard_flow"
)

type uncoverMockRunner struct {
	queries []string
	skipCh  chan struct{}
}

func (r *uncoverMockRunner) Run(ctx context.Context, cmd string, args []string, opts ...runner.Option) (string, error) {
	if cmd == "uncover" {
		var q, out string
		for i, a := range args {
			if a == "-q" && i+1 < len(args) {
				q = args[i+1]
			}
			if a == "-o" && i+1 < len(args) {
				out = args[i+1]
			}
		}
		r.queries = append(r.queries, q)
		if out != "" {
			if strings.HasPrefix(q, "ssl:") {
				_ = os.WriteFile(out, []byte(`{"host":"ssl.example.com","port":443}`+"\n"), 0644)
			} else {
				_ = os.WriteFile(out, []byte(`{"host":"app.example.com","port":80}`+"\n"), 0644)
			}
		}
		if strings.HasPrefix(q, "ssl:") && r.skipCh != nil {
			r.skipCh <- struct{}{}
			<-ctx.Done()
			return "", ctx.Err()
		}
	}
	return "", nil
}

func TestStepSearchEngineRecon_NoKeysSkipsGracefully(t *testing.T) {
	_, tmpDir := setupTestEnv(t)

	dbScan, err := database.CreateScan("example.com", "wildcard", tmpDir, "{}")
	if err != nil {
		t.Fatal(err)
	}
	stateMgr := scan.NewManager(paths.StateDir())
	state, err := stateMgr.CreateState(dbScan.ID, "example.com", "wildcard", tmpDir, len(scan.WildcardSteps), nil)
	if err != nil {
		t.Fatal(err)
	}

	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.UncoverOut), 0755)
	// Seed stale uncover artifacts from an earlier scan of the same domain.
	_ = os.WriteFile(files.UncoverOut, []byte(`{"host":"stale.example.com"}`+"\n"), 0644)
	_ = os.WriteFile(files.UncoverHostsOut, []byte("stale.example.com\n"), 0644)
	_ = os.WriteFile(files.UncoverURLsOut, []byte("https://stale.example.com/\n"), 0644)

	mr := &uncoverMockRunner{}
	cfg := config.DefaultConfig()
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com", Cfg: cfg},
		GoCtx:     context.Background(),
		ScanID:    dbScan.ID,
		StateMgr:  stateMgr,
		State:     state,
		F:         files,
		Tb:        tools.New(mr, &cfg.Tools), // nil/empty APIKeys -> no uncover keys
	}

	wildcard_flow.StepSearchEngineRecon(c)

	if len(mr.queries) != 0 {
		t.Errorf("expected uncover not to execute without API keys, ran queries=%v", mr.queries)
	}
	if state.IsStepFailed("search_engine_recon") {
		t.Errorf("expected search_engine_recon NOT to fail when uncover keys are unconfigured, failed=%+v", state.FailedSteps)
	}
	if !state.IsStepCompleted("search_engine_recon") {
		t.Error("expected search_engine_recon to be marked completed on graceful skip")
	}
	for _, f := range []string{files.UncoverOut, files.UncoverHostsOut, files.UncoverURLsOut} {
		data, _ := os.ReadFile(f)
		if len(strings.TrimSpace(string(data))) != 0 {
			t.Errorf("expected stale file %s cleared on skip, got %q", f, string(data))
		}
	}
}

func TestStepSearchEngineRecon_RunsPrimaryAndSSLAndHandlesSkip(t *testing.T) {
	_, tmpDir := setupTestEnv(t)

	dbScan, err := database.CreateScan("example.com", "wildcard", tmpDir, "{}")
	if err != nil {
		t.Fatal(err)
	}
	stateMgr := scan.NewManager(paths.StateDir())
	state, err := stateMgr.CreateState(dbScan.ID, "example.com", "wildcard", tmpDir, len(scan.WildcardSteps), nil)
	if err != nil {
		t.Fatal(err)
	}

	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.UncoverOut), 0755)

	skipCh := make(chan struct{}, 1)
	mr := &uncoverMockRunner{skipCh: skipCh}
	cfg := config.DefaultConfig()
	tb := tools.New(mr, &cfg.Tools).WithAPIKeys(&config.APIKeysConfig{Shodan: "test-shodan"})

	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com", Cfg: cfg},
		GoCtx:     context.Background(),
		SkipChan:  skipCh,
		ScanID:    dbScan.ID,
		StateMgr:  stateMgr,
		State:     state,
		F:         files,
		Tb:        tb,
	}

	wildcard_flow.StepSearchEngineRecon(c)

	wantQueries := []string{"example.com", `ssl:"example.com"`}
	if !slices.Equal(mr.queries, wantQueries) {
		t.Errorf("expected uncover queries %v, got %v", wantQueries, mr.queries)
	}
	if state.IsStepFailed("search_engine_recon") || !state.IsStepCompleted("search_engine_recon") {
		t.Errorf("expected search_engine_recon completed cleanly on SSL skip, failed=%v completed=%v",
			state.IsStepFailed("search_engine_recon"), state.IsStepCompleted("search_engine_recon"))
	}
	hostsData, _ := os.ReadFile(files.UncoverHostsOut)
	if !strings.Contains(string(hostsData), "app.example.com") {
		t.Errorf("expected primary query host preserved in %s, got %q", files.UncoverHostsOut, string(hostsData))
	}
}

func TestStepActiveEnumAndGitHubRecon_SkipClearsStaleOutputs(t *testing.T) {
	_, tmpDir := setupTestEnv(t)

	stateMgr := scan.NewManager(paths.StateDir())
	state, err := stateMgr.CreateState(88, "example.com", "wildcard", tmpDir, len(scan.WildcardSteps), nil)
	if err != nil {
		t.Fatal(err)
	}

	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.AmassOut), 0755)
	_ = os.WriteFile(files.AmassOut, []byte("stale-amass.example.com\n"), 0644)
	_ = os.WriteFile(files.GithubSubsOut, []byte("stale-gh.example.com\n"), 0644)

	cfg := config.DefaultConfig()
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{
			Domain:      "example.com",
			SkipAmass:   true,
			GitHubToken: "",
			Cfg:         cfg,
		},
		GoCtx:    context.Background(),
		StateMgr: stateMgr,
		State:    state,
		F:        files,
	}

	wildcard_flow.StepActiveEnum(c)
	wildcard_flow.StepGitHubRecon(c)

	for _, f := range []string{files.AmassOut, files.GithubSubsOut} {
		data, _ := os.ReadFile(f)
		if len(strings.TrimSpace(string(data))) != 0 {
			t.Errorf("expected stale file %s cleared on skip, got %q", f, string(data))
		}
	}
}
