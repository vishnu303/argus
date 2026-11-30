package setup_test

import (
	"os"
	"path/filepath"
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
