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

func TestContainsWord(t *testing.T) {
	tests := []struct {
		s        string
		word     string
		expected bool
	}{
		{"ubuntu debian arch", "debian", true},
		{"ubuntu debian arch", "debi", false},
		{"ubuntu debian arch", "ubuntu", true},
		{"ubuntu debian arch", "centos", false},
		{"  debian   ", "debian", true},
	}

	for _, tt := range tests {
		got := setup.ContainsWord(tt.s, tt.word)
		if got != tt.expected {
			t.Errorf("ContainsWord(%q, %q) = %v, want %v", tt.s, tt.word, got, tt.expected)
		}
	}
}

func TestPathListContains(t *testing.T) {
	tests := []struct {
		list     string
		dir      string
		expected bool
	}{
		{"/usr/bin:/bin:/usr/local/bin", "/usr/bin", true},
		{"/usr/bin:/bin:/usr/local/bin", "/usr/local/bin", true},
		{"/usr/bin:/bin:/usr/local/bin", "/bin", true},
		{"/usr/bin:/bin:/usr/local/bin", "/usr/bin/../bin", true},
		{"/usr/binbackup:/bin:/usr/local/bin", "/usr/bin", false},
		{"/usr/bin:/bin:/usr/local/bin", "/usr/binbackup", false},
	}

	for _, tt := range tests {
		list := strings.ReplaceAll(tt.list, ":", string(os.PathListSeparator))
		dir := tt.dir
		got := setup.PathListContains(list, dir)
		if got != tt.expected {
			t.Errorf("PathListContains(%q, %q) = %v, want %v", list, dir, got, tt.expected)
		}
	}
}

func TestAppendLinesToFile(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "argus_prereq_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	filePath := filepath.Join(tempDir, "test_config")

	initialContent := "line1\nline2\n"
	err = os.WriteFile(filePath, []byte(initialContent), 0644)
	if err != nil {
		t.Fatalf("failed to write initial file: %v", err)
	}

	comment := "# test comment"
	lines := []string{"line3", "line4"}

	added, err := setup.AppendLinesToFile(filePath, lines, comment)
	if err != nil {
		t.Fatalf("AppendLinesToFile first run failed: %v", err)
	}
	if !added {
		t.Error("expected added = true on first run, got false")
	}

	contentBytes, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("failed to read file: %v", err)
	}
	content := string(contentBytes)
	if !strings.Contains(content, "line3") || !strings.Contains(content, "line4") || !strings.Contains(content, comment) {
		t.Errorf("file content missing expected appended lines: %s", content)
	}

	addedSecond, err := setup.AppendLinesToFile(filePath, lines, comment)
	if err != nil {
		t.Fatalf("AppendLinesToFile second run failed: %v", err)
	}
	if addedSecond {
		t.Error("expected added = false on second run (idempotency check), got true")
	}

	contentBytesSecond, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("failed to read file: %v", err)
	}
	contentSecond := string(contentBytesSecond)
	if contentSecond != content {
		t.Errorf("file content changed on second run: %s", contentSecond)
	}
}

func TestWarnShadowedBinaries(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tmpDir)
	paths.ResetForTest()
	defer paths.ResetForTest()

	shadowDir := filepath.Join(tmpDir, "usr-bin")
	goPath := filepath.Join(tmpDir, "go")
	goBinDir := filepath.Join(goPath, "bin")
	_ = os.MkdirAll(shadowDir, 0755)
	_ = os.MkdirAll(goBinDir, 0755)

	shadowBin := filepath.Join(shadowDir, "subfinder")
	managedBin := filepath.Join(goBinDir, "subfinder")
	_ = os.WriteFile(shadowBin, []byte("old"), 0755)
	_ = os.WriteFile(managedBin, []byte("new"), 0755)
	t.Setenv("GOPATH", goPath)

	logger, err := setup.NewSetupLogger()
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	ctx := &setup.SetupContext{
		InitialPATH: shadowDir + string(os.PathListSeparator) + goBinDir,
		Logger:      logger,
	}
	setup.WarnShadowedBinaries(ctx)
	_ = logger.Close()

	logBytes, err := os.ReadFile(logger.Path())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logBytes), "[path-shadow]") || !strings.Contains(string(logBytes), shadowBin) {
		t.Errorf("expected path-shadow warning mentioning %s, got:\n%s", shadowBin, string(logBytes))
	}
}

func TestIsDpkgStatusInstalled(t *testing.T) {
	cases := []struct {
		status string
		want   bool
	}{
		{" install ok installed", true},
		{"install ok installed", true},
		{"deinstall ok config-files", false}, // rc state: removed, config files remain
		{"install ok half-installed", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := setup.IsDpkgStatusInstalled(tc.status); got != tc.want {
			t.Errorf("IsDpkgStatusInstalled(%q) = %v, want %v", tc.status, got, tc.want)
		}
	}
}

func TestRunSysCmd_RespectsCancelledContext(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX sleep")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	err := setup.RunSysCmd(ctx, &setup.SetupContext{Context: ctx}, "sleep", "30")
	if err == nil {
		t.Fatal("expected an error from a cancelled context")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("runSysCmd took %s; sudo/apt must abort promptly on cancellation", elapsed)
	}
}

func TestAppendLinesToFile_IgnoresCommentedLine(t *testing.T) {
	rc := filepath.Join(t.TempDir(), ".bashrc")
	line := `export PATH="$HOME/.local/bin:$PATH"`
	if err := os.WriteFile(rc, []byte("# "+line+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	added, err := setup.AppendLinesToFile(rc, []string{line}, "# Argus PATH configuration")
	if err != nil {
		t.Fatalf("AppendLinesToFile error: %v", err)
	}
	if !added {
		t.Fatal("a commented-out line must not suppress the real append")
	}
	content, err := os.ReadFile(rc)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(content), line) != 2 {
		t.Fatalf("expected both the commented and the live line, got:\n%s", content)
	}

	added, err = setup.AppendLinesToFile(rc, []string{line}, "# Argus PATH configuration")
	if err != nil {
		t.Fatalf("second AppendLinesToFile error: %v", err)
	}
	if added {
		t.Fatal("expected no append once the live line is present")
	}
}
