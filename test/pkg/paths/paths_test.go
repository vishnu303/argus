package paths_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vishnu303/argus/pkg/paths"
)

func TestPaths(t *testing.T) {
	paths.ResetForTest()
	tempDir := t.TempDir()

	// Set the environment variable so we have a deterministic home directory
	t.Setenv("ARGUS_HOME", tempDir)

	err := paths.Init()
	if err != nil {
		t.Fatalf("unexpected error during paths.Init(): %v", err)
	}

	home := paths.ArgusHome()
	if home != tempDir {
		t.Errorf("expected home to be %q, got %q", tempDir, home)
	}

	state := paths.StateDir()
	expectedState := filepath.Join(tempDir, "state")
	if state != expectedState {
		t.Errorf("expected state dir %q, got %q", expectedState, state)
	}

	scans := paths.ScansDir()
	expectedScans := filepath.Join(tempDir, "scans")
	if scans != expectedScans {
		t.Errorf("expected scans dir %q, got %q", expectedScans, scans)
	}

	reports := paths.ReportsDir()
	expectedReports := filepath.Join(tempDir, "reports")
	if reports != expectedReports {
		t.Errorf("expected reports dir %q, got %q", expectedReports, reports)
	}

	db := paths.DatabasePath()
	expectedDB := filepath.Join(tempDir, "argus.db")
	if db != expectedDB {
		t.Errorf("expected db path %q, got %q", expectedDB, db)
	}

	cfg := paths.ConfigPath()
	expectedCfg := filepath.Join(tempDir, "config.yaml")
	if cfg != expectedCfg {
		t.Errorf("expected config path %q, got %q", expectedCfg, cfg)
	}

	logs := paths.LogsDir()
	expectedLogs := filepath.Join(tempDir, "logs")
	if logs != expectedLogs {
		t.Errorf("expected logs dir %q, got %q", expectedLogs, logs)
	}
}

func TestEnvHomeDirectoryCreation(t *testing.T) {
	paths.ResetForTest()

	tempDir := t.TempDir()
	nonExistentSubdir := filepath.Join(tempDir, "new_home_env")
	t.Setenv("ARGUS_HOME", nonExistentSubdir)

	err := paths.Init()
	if err != nil {
		t.Fatalf("unexpected error during paths.Init(): %v", err)
	}

	// Verify that the directory was created successfully
	if _, err := os.Stat(nonExistentSubdir); os.IsNotExist(err) {
		t.Errorf("expected directory %q to be created, but it does not exist", nonExistentSubdir)
	}
}

func TestPaths_FailedMkdirAllDoesNotPublishArgusHome(t *testing.T) {
	paths.ResetForTest()
	defer paths.ResetForTest()

	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARGUS_HOME", filepath.Join(blocker, "child"))

	if err := paths.Init(); err == nil {
		t.Fatalf("expected paths.Init() to fail when ARGUS_HOME parent is a file")
	}
	defer func() {
		if r := recover(); r == nil {
			t.Errorf("expected ArgusHome() to panic when Init() failed rather than returning an uncreated dir")
		}
	}()
	_ = paths.ArgusHome()
}
