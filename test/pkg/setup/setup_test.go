package setup_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/setup"
)

func TestSetupContextHelpers(t *testing.T) {
	ctx := &setup.SetupContext{
		Config: setup.RunConfig{
			Verbose:     true,
			ForceUpdate: false,
		},
	}

	if !ctx.IsVerbose() {
		t.Error("expected IsVerbose to be true")
	}

	if ctx.IsForceUpdate() {
		t.Error("expected IsForceUpdate to be false")
	}
}

func TestSetupLogger(t *testing.T) {
	t.Setenv("ARGUS_HOME", t.TempDir())
	paths.ResetForTest()
	defer paths.ResetForTest()

	logger, err := setup.NewSetupLogger()
	if err != nil {
		t.Fatalf("unexpected error creating NewSetupLogger: %v", err)
	}
	defer logger.Close()

	if logger.Path() == "" {
		t.Error("expected logger path to be non-empty")
	}

	base := filepath.Base(logger.Path())
	if !strings.HasPrefix(base, "setup_") || !strings.HasSuffix(base, ".log") {
		t.Errorf("expected setup log file name of format setup_*.log, got %q (path %q)", base, logger.Path())
	}

	logger.Write("Test setup log entry")

	logger.Close()

	content, err := os.ReadFile(logger.Path())
	if err != nil {
		t.Fatalf("failed to read setup log: %v", err)
	}

	if !strings.Contains(string(content), "Test setup log entry") {
		t.Error("expected log file to contain the write message")
	}
}

func TestResolveGOPATH(t *testing.T) {
	// When GOPATH is set, it must be honoured verbatim.
	t.Setenv("GOPATH", "")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("cannot determine home dir")
	}
	if got, gerr := setup.ResolveGOPATH(); gerr != nil || got != filepath.Join(home, "go") {
		t.Errorf("ResolveGOPATH() with empty GOPATH = (%q, %v), want %q", got, gerr, filepath.Join(home, "go"))
	}

	// Explicit GOPATH wins.
	custom := filepath.Join(t.TempDir(), "custom_gopath")
	t.Setenv("GOPATH", custom)
	got, err := setup.ResolveGOPATH()
	if err != nil {
		t.Fatalf("ResolveGOPATH() error: %v", err)
	}
	if got != custom {
		t.Errorf("ResolveGOPATH() = %q, want %q", got, custom)
	}
}

func TestInstallGoToolsSection_StopsOnCancelledContext(t *testing.T) {
	emptyDir := t.TempDir()
	t.Setenv("PATH", emptyDir)
	t.Setenv("GOPATH", emptyDir)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	installed, skipped, failed := setup.InstallGoToolsSection(&setup.SetupContext{
		Context: ctx,
		Config:  setup.RunConfig{Verbose: true},
	})
	if installed != 0 || skipped != 0 || failed != 1 {
		t.Errorf("InstallGoToolsSection cancelled = (%d, %d, %d), want (0, 0, 1)", installed, skipped, failed)
	}
}

func TestRunCommandWithTimeout_KillsProcessGroup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process group termination test requires POSIX shell")
	}

	t.Setenv("ARGUS_HOME", t.TempDir())
	paths.ResetForTest()
	defer paths.ResetForTest()

	logger, err := setup.NewSetupLogger()
	if err != nil {
		t.Fatalf("NewSetupLogger: %v", err)
	}
	defer logger.Close()

	ctx := &setup.SetupContext{
		Context: context.Background(),
		Config:  setup.RunConfig{Verbose: false},
		Logger:  logger,
	}

	start := time.Now()
	cmdErr := ctx.RunCommandWithTimeout(150*time.Millisecond, "pgid-timeout-test", "sh", "-c", "sleep 30 & wait")
	elapsed := time.Since(start)

	if cmdErr == nil {
		t.Fatal("expected timeout error from RunCommandWithTimeout")
	}
	if elapsed > 3*time.Second {
		t.Errorf("RunCommandWithTimeout waited too long for child process group: %v", elapsed)
	}
}

func TestValidateToolFilter_AndWantsAny(t *testing.T) {
	if err := setup.ValidateToolFilter([]string{"nuclei,subfinder", "seclists", "templates"}); err != nil {
		t.Fatalf("expected valid filter list, got error: %v", err)
	}
	if err := setup.ValidateToolFilter([]string{"nuclei", "definitely-unknown-tool"}); err == nil {
		t.Fatal("expected ValidateToolFilter to reject unknown tool filter")
	}

	ctx := &setup.SetupContext{
		Config: setup.RunConfig{
			ForceUpdate: true,
			Tools:       []string{"nuclei,seclists"},
		},
	}
	if !ctx.WantsAny("nuclei", "go") {
		t.Error("expected WantsAny to match nuclei")
	}
	if ctx.WantsAny("amass", "go") {
		t.Error("did not expect WantsAny to match amass when filtered to nuclei,seclists")
	}
	if !ctx.IsForceUpdate() {
		t.Error("expected IsForceUpdate to be true")
	}
}

func TestFetchLatestGoModuleVersions_ParsesPartialErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stub requires POSIX sh")
	}
	binDir := t.TempDir()
	fakeGo := filepath.Join(binDir, "go")
	script := `#!/bin/sh
cat << 'EOF'
{"Path":"github.com/projectdiscovery/nuclei/v3","Version":"v3.11.1","Query":"latest"}
{"Path":"github.com/nonexistent/mod","Version":"latest","Error":{"Err":"not found"}}
EOF
`
	if err := os.WriteFile(fakeGo, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	ctx := &setup.SetupContext{Context: context.Background()}
	versions := setup.FetchLatestGoModuleVersions(ctx, []string{
		"github.com/projectdiscovery/nuclei/v3@latest",
		"github.com/nonexistent/mod@latest",
	})
	if versions["github.com/projectdiscovery/nuclei/v3"] != "v3.11.1" {
		t.Errorf("expected nuclei version v3.11.1, got %v", versions)
	}
	if _, exists := versions["github.com/nonexistent/mod"]; exists {
		t.Errorf("expected errored module omitted from versions map, got %v", versions)
	}
}

func TestNeedsPrerequisites_TemplatesAlias(t *testing.T) {
	templates := &setup.SetupContext{Config: setup.RunConfig{Tools: []string{"templates"}}}
	if !setup.NeedsPrerequisites(templates) {
		t.Error("--tool templates must run prerequisites so ~/go/bin reaches PATH for nuclei")
	}
	if setup.NeedsGoRuntime(templates) {
		t.Error("--tool templates needs the nuclei binary, not a Go toolchain")
	}

	seclists := &setup.SetupContext{Config: setup.RunConfig{Tools: []string{"seclists"}}}
	if setup.NeedsPrerequisites(seclists) {
		t.Error("--tool seclists must not run prerequisites")
	}
}

func TestGoInstallTimeout_ExceedsDefault(t *testing.T) {
	if setup.GoInstallTimeout <= setup.DefaultCommandTimeout {
		t.Errorf("GoInstallTimeout = %s, want more than the default %s: a cold-cache nuclei build exceeds it",
			setup.GoInstallTimeout, setup.DefaultCommandTimeout)
	}
}

func TestRemoveOrphanedDirs_Guarded(t *testing.T) {
	parent := t.TempDir()
	orphan := filepath.Join(parent, "thing.old-123")
	if err := os.MkdirAll(orphan, 0755); err != nil {
		t.Fatal(err)
	}

	// An interrupted swap can leave the only good copy inside the backup.
	if n := setup.RemoveOrphanedDirs(parent, []string{"thing.old-*"}, func() bool { return false }); n != 0 {
		t.Fatalf("removed %d orphan(s) while the guard reported the live install missing", n)
	}
	if _, err := os.Stat(orphan); err != nil {
		t.Fatalf("orphan should have been preserved, stat err: %v", err)
	}

	if n := setup.RemoveOrphanedDirs(parent, []string{"thing.old-*"}, func() bool { return true }); n != 1 {
		t.Fatalf("RemoveOrphanedDirs = %d, want 1", n)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("orphan should have been removed, stat err: %v", err)
	}

	// A nil guard marks a pattern that is always safe to reclaim.
	stage := filepath.Join(parent, ".stage-1")
	if err := os.MkdirAll(stage, 0755); err != nil {
		t.Fatal(err)
	}
	if n := setup.RemoveOrphanedDirs(parent, []string{".stage-*"}, nil); n != 1 {
		t.Fatalf("RemoveOrphanedDirs with a nil guard = %d, want 1", n)
	}
}

func TestResolveNucleiPath_GopathFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory layout")
	}
	gopath := t.TempDir()
	goBin := filepath.Join(gopath, "bin")
	if err := os.MkdirAll(goBin, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goBin, "nuclei"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}

	// nuclei is deliberately absent from PATH: that is the fresh-install situation
	// where the template update used to be silently skipped.
	t.Setenv("GOPATH", gopath)
	t.Setenv("PATH", t.TempDir())

	if got, want := setup.ResolveNucleiPath(), filepath.Join(goBin, "nuclei"); got != want {
		t.Fatalf("ResolveNucleiPath = %q, want %q", got, want)
	}
}

func TestRunTemplatesIfWanted_FailsWithoutToolFilter(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script stub requires WSL/Linux")
	}
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "nuclei"), []byte("#!/bin/sh\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)

	// No Tools filter: a template failure must still count, or setup exits 0 while broken.
	updating := &setup.SetupContext{Context: context.Background(), Config: setup.RunConfig{ForceUpdate: true}}
	if got := setup.RunTemplatesIfWanted(updating, false); got != 1 {
		t.Fatalf("RunTemplatesIfWanted without a filter = %d failures, want 1", got)
	}

	// A plain setup must not refresh templates when nuclei was not just installed.
	plain := &setup.SetupContext{Context: context.Background()}
	if got := setup.RunTemplatesIfWanted(plain, false); got != 0 {
		t.Fatalf("RunTemplatesIfWanted without --update = %d, want 0", got)
	}
}

func TestInstallGoToolsSection_SequentialExecution(t *testing.T) {
	if setup.MaxConcurrentGoInstalls != 1 {
		t.Fatalf("MaxConcurrentGoInstalls = %d, want 1", setup.MaxConcurrentGoInstalls)
	}
	if runtime.GOOS == "windows" {
		t.Skip("shell script stub requires POSIX sh")
	}

	binDir := t.TempDir()
	activeDir := t.TempDir()
	fakeGo := filepath.Join(binDir, "go")
	script := `#!/bin/sh
PATH=/usr/bin:/bin
if ! mkdir "$ACTIVE_DIR/lock" 2>/dev/null; then
	echo "concurrent go install detected" >&2
	exit 1
fi
sleep 0.05
rmdir "$ACTIVE_DIR/lock"
`
	if err := os.WriteFile(fakeGo, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("ACTIVE_DIR", activeDir)
	t.Setenv("PATH", binDir)
	t.Setenv("GOPATH", t.TempDir())

	installed, skipped, failed := setup.InstallGoToolsSection(&setup.SetupContext{
		Context: context.Background(),
		Config: setup.RunConfig{
			Verbose: true,
			Tools:   []string{"httpx,tlsx"},
		},
	})
	if installed != 2 || skipped != 0 || failed != 0 {
		t.Fatalf("InstallGoToolsSection sequential = (%d, %d, %d), want (2, 0, 0)", installed, skipped, failed)
	}
}
