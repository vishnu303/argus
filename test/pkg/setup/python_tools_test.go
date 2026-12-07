package setup_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/vishnu303/argus/pkg/setup"
)

func TestIsValidPythonModule(t *testing.T) {
	tests := []struct {
		name   string
		module string
		want   bool
	}{
		{"valid lowercase", "cloud_enum", true},
		{"valid camelcase", "Sublist3r", true},
		{"valid with digits", "module123", true},
		{"invalid starting with digit", "123module", false},
		{"invalid with dash", "cloud-enum", false},
		{"invalid with spaces", "cloud enum", false},
		{"invalid with special char", "cloud;enum", false},
		{"empty string", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := setup.IsValidPythonModule(tt.module); got != tt.want {
				t.Errorf("IsValidPythonModule(%q) = %v, want %v", tt.module, got, tt.want)
			}
		})
	}
}

func TestSublist3rPinArgs(t *testing.T) {
	pinArgs := *setup.Sublist3rPinArgs

	// Assert urllib3<2 present
	foundUrllib3Pin := false
	for _, arg := range pinArgs {
		if arg == "urllib3<2" {
			foundUrllib3Pin = true
		}
	}
	if !foundUrllib3Pin {
		t.Errorf("expected 'urllib3<2' to be present in Sublist3rPinArgs, got %v", pinArgs)
	}

	// Assert --upgrade absent
	for _, arg := range pinArgs {
		if arg == "--upgrade" {
			t.Errorf("expected '--upgrade' to be absent from Sublist3rPinArgs, but it was found")
		}
	}
}

func TestPythonToolsSection_CountsInvalidModuleFailure(t *testing.T) {
	binDir := t.TempDir()
	fakePip := filepath.Join(binDir, "pip3")
	if err := os.WriteFile(fakePip, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)

	installed, skipped, failed := setup.RunPythonToolsWithModuleForTest("badtool", "badpkg", "badcmd", "123-invalid")
	if installed != 0 || skipped != 0 || failed != 1 {
		t.Errorf("RunPythonToolsWithModuleForTest invalid = (%d, %d, %d), want (0, 0, 1)", installed, skipped, failed)
	}
}

func TestPipInstallArgs_UpgradeAndNoCache(t *testing.T) {
	updateArgs := setup.PipInstallArgs(true, true, true, "git+https://example.com/repo.git")
	for _, want := range []string{"install", "--break-system-packages", "--upgrade", "--no-cache-dir", "git+https://example.com/repo.git"} {
		if !slices.Contains(updateArgs, want) {
			t.Errorf("expected %q in pip update args %v", want, updateArgs)
		}
	}

	freshArgs := setup.PipInstallArgs(false, false, false, "sublist3r")
	if slices.Contains(freshArgs, "--upgrade") || slices.Contains(freshArgs, "--no-cache-dir") {
		t.Errorf("did not expect upgrade flags on fresh non-git install: %v", freshArgs)
	}
}

func TestInstallPythonToolsSection_ForceUpdatePassesUpgrade(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script stub requires WSL/Linux")
	}

	tmpDir := t.TempDir()
	binDir := filepath.Join(tmpDir, "bin")
	_ = os.MkdirAll(binDir, 0755)
	logFile := filepath.Join(tmpDir, "pip_calls.log")

	pipStub := `#!/bin/sh
if [ "$1" = "install" ] && [ "$2" = "--help" ]; then
  echo "--break-system-packages"
  exit 0
fi
echo "$@" >> "` + logFile + `"
exit 0
`
	_ = os.WriteFile(filepath.Join(binDir, "pip3"), []byte(pipStub), 0755)
	_ = os.WriteFile(filepath.Join(binDir, "cloud_enum"), []byte("#!/bin/sh\nexit 0\n"), 0755)
	_ = os.WriteFile(filepath.Join(binDir, "sublist3r"), []byte("#!/bin/sh\nexit 0\n"), 0755)
	t.Setenv("PATH", binDir)

	ctx := &setup.SetupContext{
		Context: context.Background(),
		Config:  setup.RunConfig{ForceUpdate: true, Tools: []string{"cloud_enum"}},
	}
	installed, skipped, failed := setup.InstallPythonToolsSection(ctx)
	if installed != 1 || skipped != 0 || failed != 0 {
		t.Fatalf("InstallPythonToolsSection = (%d, %d, %d), want (1, 0, 0)", installed, skipped, failed)
	}

	logged, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "--upgrade") || !strings.Contains(string(logged), "--no-cache-dir") {
		t.Errorf("expected pip3 update to pass --upgrade and --no-cache-dir, got %q", string(logged))
	}
}
