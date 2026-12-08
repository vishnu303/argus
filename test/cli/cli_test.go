package cli_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vishnu303/argus/cli"
	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/scan"
)

func TestCLIHelpAndVersion(t *testing.T) {
	tempDir := t.TempDir()
	os.Setenv("ARGUS_HOME", tempDir)
	defer os.Unsetenv("ARGUS_HOME")

	// Save original args
	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()

	// 1. Test running with --help
	os.Args = []string{"argus", "--help"}
	err := cli.Execute()
	if err != nil {
		t.Fatalf("unexpected error running help command: %v", err)
	}

	// 2. Test running version command
	os.Args = []string{"argus", "version"}
	err = cli.Execute()
	if err != nil {
		t.Fatalf("unexpected error running version command: %v", err)
	}
}

func TestCLIConfig_GlobalFlagAndTypedKeys(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tempDir)
	paths.ResetForTest()
	_ = paths.Init()

	customCfg := filepath.Join(tempDir, "custom.yaml")
	if err := config.Save(config.DefaultConfig(), customCfg); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cli.ConfigPath = ""
		_ = database.Close()
	}()

	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()

	os.Args = []string{"argus", "--config", customCfg, "config", "set", "notifications.telegram_bot_token", "123:abc"}
	if err := cli.Execute(); err != nil {
		t.Fatalf("config set bot_token: %v", err)
	}
	os.Args = []string{"argus", "--config", customCfg, "config", "set", "notifications.telegram_chat_id", "999"}
	if err := cli.Execute(); err != nil {
		t.Fatalf("config set chat_id: %v", err)
	}
	os.Args = []string{"argus", "--config", customCfg, "config", "set", "rate_limits.global_rps", "12"}
	if err := cli.Execute(); err != nil {
		t.Fatalf("config set global_rps: %v", err)
	}

	loaded, err := config.Load(customCfg)
	if err != nil {
		t.Fatalf("config.Load(customCfg): %v", err)
	}
	if loaded.Notifications.TelegramBotToken != "123:abc" || loaded.Notifications.TelegramChatID != "999" || !loaded.Notifications.Enabled {
		t.Fatalf("expected Telegram settings and Enabled=true written to custom config, got %+v", loaded.Notifications)
	}
	if loaded.RateLimits.GlobalRPS != 12 {
		t.Errorf("expected GlobalRPS=12, got %d", loaded.RateLimits.GlobalRPS)
	}
	if _, err := os.Stat(config.GetDefaultConfigPath()); err == nil {
		t.Errorf("expected default config path %q not to be written when --config is given", config.GetDefaultConfigPath())
	}
}

func TestCLIScansResumeHelpAndDeleteTargetStateCleanup(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tempDir)
	paths.ResetForTest()
	_ = paths.Init()

	customCfg := filepath.Join(tempDir, "cli_del.yaml")
	cfg := config.DefaultConfig()
	cfg.General.DatabasePath = filepath.Join(tempDir, "del.db")
	if err := config.Save(cfg, customCfg); err != nil {
		t.Fatal(err)
	}
	if err := database.Initialize(cfg.General.DatabasePath); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cli.ConfigPath = ""
		_ = database.Close()
	}()

	// Create both a recorded scan ResultDir and a sibling traversal sentinel outside ScansDir.
	scanDir := filepath.Join(paths.ScansDir(), "victim.example.com")
	if err := os.MkdirAll(scanDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scanDir, "res.txt"), []byte("victim"), 0644); err != nil {
		t.Fatal(err)
	}
	escapedDir := filepath.Join(tempDir, "escaped")
	if err := os.MkdirAll(escapedDir, 0755); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(escapedDir, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("keep"), 0644); err != nil {
		t.Fatal(err)
	}

	scanRec, err := database.CreateScan("victim.example.com", "wildcard", scanDir, "{}")
	if err != nil {
		t.Fatal(err)
	}
	mgr := scan.NewManager(paths.StateDir())
	if _, err := mgr.CreateState(scanRec.ID, "victim.example.com", "wildcard", scanDir, len(scan.WildcardSteps), nil); err != nil {
		t.Fatal(err)
	}

	// Also register a scan with a traversal target name whose fallback under ScansDir must be rejected.
	if _, err := database.CreateScan("../escaped", "wildcard", "", "{}"); err != nil {
		t.Fatal(err)
	}

	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()

	os.Args = []string{"argus", "--config", customCfg, "scans", "resume", "--help"}
	if err := cli.Execute(); err != nil {
		t.Fatalf("scans resume --help failed: %v", err)
	}

	os.Args = []string{"argus", "--config", customCfg, "delete", "target", "victim.example.com", "--files"}
	if err := cli.Execute(); err != nil {
		t.Fatalf("delete target failed: %v", err)
	}
	os.Args = []string{"argus", "--config", customCfg, "delete", "target", "../escaped", "--files"}
	if err := cli.Execute(); err != nil {
		t.Fatalf("delete traversal target failed: %v", err)
	}

	// Resumable state file and scanDir must be deleted cleanly, while escapedDir outside ScansDir stays intact.
	if _, err := mgr.LoadState(scanRec.ID); err == nil {
		t.Error("expected state file for deleted target scan to be removed")
	}
	if _, err := os.Stat(scanDir); !os.IsNotExist(err) {
		t.Errorf("expected recorded scanDir to be deleted, stat err=%v", err)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Errorf("expected traversal target outside ScansDir not to be deleted, stat err=%v", err)
	}
	if !strings.Contains(paths.ScansDir(), tempDir) {
		t.Errorf("unexpected ScansDir: %s", paths.ScansDir())
	}
}

func captureStdoutForTest(t *testing.T, fn func()) string {
	t.Helper()
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	defer func() {
		os.Stdout = origStdout
	}()

	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()

	fn()
	_ = w.Close()
	out := <-done
	_ = r.Close()
	return out
}

func TestCLIRecoveryAndHelpAndHeaders(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tempDir)
	paths.ResetForTest()
	_ = paths.Init()

	corruptCfg := filepath.Join(tempDir, "corrupt.yaml")
	if err := os.WriteFile(corruptCfg, []byte(":::[invalid yaml"), 0644); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cli.ConfigPath = ""
		_ = database.Close()
	}()

	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()

	for _, cmdArgs := range [][]string{
		{"argus", "--config", corruptCfg, "version"},
		{"argus", "--config", corruptCfg, "config", "path"},
		{"argus", "--config", corruptCfg, "config", "show"},
		{"argus", "--config", corruptCfg, "config", "reset"},
	} {
		os.Args = cmdArgs
		if err := cli.Execute(); err != nil {
			t.Fatalf("%v failed with corrupt config: %v", cmdArgs, err)
		}
	}

	if _, err := config.Load(corruptCfg); err != nil {
		t.Fatalf("expected config reset to produce valid YAML, load err=%v", err)
	}
	if _, err := os.Stat(corruptCfg + ".backup"); err != nil {
		t.Errorf("expected corrupt config backup file, stat err=%v", err)
	}

	// Wildcard help must list step 13 (Directory Fuzzing) before step 14 (JS Deep Analysis) and stringArray -H.
	helpOut := captureStdoutForTest(t, func() {
		os.Args = []string{"argus", "wildcard", "--help"}
		if err := cli.Execute(); err != nil {
			t.Fatalf("wildcard --help failed: %v", err)
		}
	})
	idxDir := strings.Index(helpOut, "13. Directory Fuzzing")
	idxJS := strings.Index(helpOut, "14. JavaScript Deep Analysis")
	if idxDir == -1 || idxJS == -1 || idxDir >= idxJS {
		t.Errorf("expected Step 13 Directory Fuzzing before Step 14 JS Deep Analysis in wildcard --help, got:\n%s", helpOut)
	}
	if !strings.Contains(helpOut, "-H, --header stringArray") {
		t.Errorf("expected wildcard --header to use stringArray in help, got:\n%s", helpOut)
	}

	// Commas inside -H header values must not be split on wildcard or scans resume.
	hdrs, err := cli.ParseWildcardHeadersForTest([]string{"-H", "Accept: text/html,application/xhtml+xml", "-H", "Cache-Control: no-cache, no-store"})
	if err != nil {
		t.Fatalf("ParseWildcardHeadersForTest failed: %v", err)
	}
	if len(hdrs) != 2 || hdrs[0] != "Accept: text/html,application/xhtml+xml" || hdrs[1] != "Cache-Control: no-cache, no-store" {
		t.Errorf("expected 2 unsplit headers, got %q", hdrs)
	}
	_, _, _, resetHdrs := cli.WildcardFlagValuesForTest()
	if len(resetHdrs) != 0 {
		t.Errorf("expected wildcard flags reset after test helper, got headers=%v", resetHdrs)
	}

	rHdrs, err := cli.ParseScansResumeHeadersForTest([]string{"-H", "Accept: application/json, text/plain"})
	if err != nil {
		t.Fatalf("ParseScansResumeHeadersForTest failed: %v", err)
	}
	if len(rHdrs) != 1 || rHdrs[0] != "Accept: application/json, text/plain" {
		t.Errorf("expected 1 unsplit resume header, got %q", rHdrs)
	}
}

func TestCLIScansDeletePurgeAndConfigValidation(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tempDir)
	paths.ResetForTest()
	_ = paths.Init()

	dbPath := filepath.Join(tempDir, "lifecycle.db")
	cfgPath := filepath.Join(tempDir, "cfg.yaml")
	cfg := config.DefaultConfig()
	cfg.General.DatabasePath = dbPath
	cfg.General.Mode = "docker"
	cfg.General.Verbose = true
	cfg.General.OutputDir = filepath.Join(tempDir, "out1")
	if err := config.Save(cfg, cfgPath); err != nil {
		t.Fatal(err)
	}
	if err := database.Initialize(dbPath); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cli.ConfigPath = ""
		cli.OutputDir = ""
		cli.Verbose = false
		cli.Mode = "native"
		_ = database.Close()
	}()

	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()

	// Seed stale package-level globals to ensure config wins when flags are omitted.
	cli.OutputDir = "/tmp/stale-output"
	cli.Verbose = false
	cli.Mode = "native"

	os.Args = []string{"argus", "--config", cfgPath, "scans", "list"}
	if err := cli.Execute(); err != nil {
		t.Fatalf("scans list failed: %v", err)
	}
	if cli.Mode != "docker" || !cli.Verbose || cli.OutputDir != cfg.General.OutputDir {
		t.Errorf("expected config values applied over stale vars, got mode=%q verbose=%v out=%q", cli.Mode, cli.Verbose, cli.OutputDir)
	}

	// Flip config back to empty/false/native; CLI globals must reset cleanly.
	cfg.General.Mode = ""
	cfg.General.Verbose = false
	cfg.General.OutputDir = ""
	if err := config.Save(cfg, cfgPath); err != nil {
		t.Fatal(err)
	}
	os.Args = []string{"argus", "--config", cfgPath, "scans", "list"}
	if err := cli.Execute(); err != nil {
		t.Fatalf("scans list (second) failed: %v", err)
	}
	if cli.Mode != "native" || cli.Verbose || cli.OutputDir != "" {
		t.Errorf("expected config reset to clear previous mode/verbose/output, got mode=%q verbose=%v out=%q", cli.Mode, cli.Verbose, cli.OutputDir)
	}

	// notifications.min_severity validation: valid normalizes, invalid does not overwrite.
	os.Args = []string{"argus", "--config", cfgPath, "config", "set", "notifications.min_severity", "HIGH"}
	if err := cli.Execute(); err != nil {
		t.Fatalf("config set min_severity valid: %v", err)
	}
	os.Args = []string{"argus", "--config", cfgPath, "config", "set", "notifications.min_severity", "bogus"}
	if err := cli.Execute(); err != nil {
		t.Fatalf("config set min_severity invalid returned unexpected error: %v", err)
	}
	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Notifications.MinSeverity != "high" {
		t.Errorf("expected normalized MinSeverity 'high' preserved after bogus set, got %q", loaded.Notifications.MinSeverity)
	}

	// scans delete + delete old must both remove scan state JSON files.
	scan1, err := database.CreateScan("one.example.com", "wildcard", tempDir, "{}")
	if err != nil {
		t.Fatal(err)
	}
	scan2, err := database.CreateScan("two.example.com", "wildcard", tempDir, "{}")
	if err != nil {
		t.Fatal(err)
	}
	mgr := scan.NewManager(paths.StateDir())
	if _, err := mgr.CreateState(scan1.ID, "one.example.com", "wildcard", tempDir, len(scan.WildcardSteps), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CreateState(scan2.ID, "two.example.com", "wildcard", tempDir, len(scan.WildcardSteps), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := database.DB.Exec("UPDATE scans SET started_at = ? WHERE id = ?", time.Now().UTC().Add(-10*24*time.Hour), scan2.ID); err != nil {
		t.Fatal(err)
	}

	os.Args = []string{"argus", "--config", cfgPath, "scans", "delete", strconv.FormatInt(scan1.ID, 10)}
	if err := cli.Execute(); err != nil {
		t.Fatalf("scans delete failed: %v", err)
	}
	if _, err := mgr.LoadState(scan1.ID); err == nil {
		t.Errorf("expected scan #%d state file removed after scans delete", scan1.ID)
	}

	os.Args = []string{"argus", "--config", cfgPath, "delete", "old", "5"}
	if err := cli.Execute(); err != nil {
		t.Fatalf("delete old failed: %v", err)
	}
	if _, err := mgr.LoadState(scan2.ID); err == nil {
		t.Errorf("expected scan #%d state file removed after delete old", scan2.ID)
	}
}

func TestCLISetupFlags(t *testing.T) {
	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()

	os.Args = []string{"argus", "setup", "--update", "--tool", "definitely-unknown-tool", "--skip-seclists"}
	err := cli.Execute()
	if err == nil || !strings.Contains(err.Error(), "unknown tool/section filter") {
		t.Fatalf("expected unknown tool/section filter error, got %v", err)
	}

	os.Args = []string{"argus", "setup", "--help"}
	if err := cli.Execute(); err != nil {
		t.Fatalf("setup --help failed: %v", err)
	}
}

func TestBuildResumeWildcardConfig_RestoresGenerateReport(t *testing.T) {
	state := &scan.State{Target: "example.com", ResultDir: "/tmp/res"}

	cfgNoReport := cli.BuildResumeWildcardConfigForTest(1, state, []byte(`{"generate_report":false}`))
	if cfgNoReport.GenerateReport {
		t.Error("expected GenerateReport=false to be preserved on resume")
	}

	cfgReportTrue := cli.BuildResumeWildcardConfigForTest(1, state, []byte(`{"generate_report":true}`))
	if !cfgReportTrue.GenerateReport {
		t.Error("expected GenerateReport=true when persisted as true")
	}

	cfgLegacy := cli.BuildResumeWildcardConfigForTest(1, state, []byte(`{"skip_amass":true}`))
	if !cfgLegacy.GenerateReport {
		t.Error("expected legacy state omitting generate_report to default to true")
	}
}
