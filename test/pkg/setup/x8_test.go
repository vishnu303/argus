package setup_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/vishnu303/argus/pkg/setup"
)

func TestNormalizeSemverCore(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"x8 4.3.0-main", "4.3.0"},
		{"v4.5.1", "4.5.1"},
		{"4.2.9", "4.2.9"},
		{"unknown output", ""},
	}
	for _, tc := range cases {
		if got := setup.NormalizeSemverCore(tc.in); got != tc.want {
			t.Errorf("NormalizeSemverCore(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestInstallX8Section_SkipsWhenMatchesLatest(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script stub requires WSL/Linux")
	}

	homeDir := t.TempDir()
	binDir := filepath.Join(homeDir, ".local", "bin")
	_ = os.MkdirAll(binDir, 0755)
	_ = os.WriteFile(filepath.Join(binDir, "x8"), []byte("#!/bin/sh\necho 'x8 4.5.0-main'\n"), 0755)

	t.Setenv("HOME", homeDir)
	t.Setenv("PATH", binDir)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tag_name":"v4.5.0"}`))
	}))
	defer srv.Close()

	restore := setup.SetX8URLsForTest(srv.URL, srv.URL)
	defer restore()

	installed, skipped, failed := setup.InstallX8Section(&setup.SetupContext{
		Context: context.Background(),
		Config:  setup.RunConfig{ForceUpdate: true},
	})
	if installed != 0 || skipped != 1 || failed != 0 {
		t.Fatalf("InstallX8Section = (%d, %d, %d), want (0, 1, 0)", installed, skipped, failed)
	}
}

func TestInstallX8Section_APIFailureDoesNotDowngrade(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script stub requires WSL/Linux")
	}

	homeDir := t.TempDir()
	binDir := filepath.Join(homeDir, ".local", "bin")
	_ = os.MkdirAll(binDir, 0755)
	dst := filepath.Join(binDir, "x8")
	_ = os.WriteFile(dst, []byte("#!/bin/sh\necho 'x8 9.9.9'\n"), 0755)

	t.Setenv("HOME", homeDir)
	t.Setenv("PATH", binDir)

	// GitHub answers 403 once the unauthenticated rate limit is exhausted; the old code
	// treated that as "offline" and installed the hardcoded pin over the newer binary.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rate limited", http.StatusForbidden)
	}))
	defer srv.Close()

	restore := setup.SetX8URLsForTest(srv.URL, srv.URL)
	defer restore()

	installed, skipped, failed := setup.InstallX8Section(&setup.SetupContext{
		Context: context.Background(),
		Config:  setup.RunConfig{ForceUpdate: true},
	})
	if installed != 0 || skipped != 1 || failed != 0 {
		t.Fatalf("InstallX8Section on API failure = (%d, %d, %d), want (0, 1, 0)", installed, skipped, failed)
	}
	existing, err := os.ReadFile(dst)
	if err != nil || !bytes.Contains(existing, []byte("9.9.9")) {
		t.Fatalf("expected the installed x8 to be kept when the releases API fails, got %q (err=%v)", string(existing), err)
	}
}

func TestInstallX8Section_AtomicUpgradeAndFailurePreservesExisting(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("precompiled x8 release download path is linux/amd64")
	}

	homeDir := t.TempDir()
	binDir := filepath.Join(homeDir, ".local", "bin")
	_ = os.MkdirAll(binDir, 0755)
	dst := filepath.Join(binDir, "x8")
	_ = os.WriteFile(dst, []byte("#!/bin/sh\necho 'x8 4.3.0-main'\n"), 0755)

	t.Setenv("HOME", homeDir)
	t.Setenv("PATH", binDir) // no cargo on PATH -> release download failure must preserve dst

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest" {
			_, _ = w.Write([]byte(`{"tag_name":"v4.5.0"}`))
			return
		}
		http.Error(w, "download unavailable", http.StatusBadGateway)
	}))
	defer failSrv.Close()

	restoreFail := setup.SetX8URLsForTest(failSrv.URL+"/latest", failSrv.URL+"/dl")
	installed, skipped, failed := setup.InstallX8Section(&setup.SetupContext{
		Context: context.Background(),
		Config:  setup.RunConfig{ForceUpdate: true},
	})
	restoreFail()

	if installed != 0 || skipped != 0 || failed != 1 {
		t.Fatalf("expected download failure without cargo = (0, 0, 1), got (%d, %d, %d)", installed, skipped, failed)
	}
	existing, err := os.ReadFile(dst)
	if err != nil || !bytes.Contains(existing, []byte("4.3.0-main")) {
		t.Fatalf("expected existing x8 binary preserved on failed update, got %q (err=%v)", string(existing), err)
	}

	// Build a >= 500KB gzipped payload and verify atomic upgrade succeeds.
	payload := append([]byte("#!/bin/sh\necho 'x8 4.5.0'\n#"), bytes.Repeat([]byte("A"), 512*1024)...)
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(payload)
	_ = gw.Close()

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest" {
			_, _ = w.Write([]byte(`{"tag_name":"v4.5.0"}`))
			return
		}
		_, _ = w.Write(gzBuf.Bytes())
	}))
	defer okSrv.Close()

	restoreOK := setup.SetX8URLsForTest(okSrv.URL+"/latest", okSrv.URL+"/dl")
	defer restoreOK()

	installed, skipped, failed = setup.InstallX8Section(&setup.SetupContext{
		Context: context.Background(),
		Config:  setup.RunConfig{ForceUpdate: true},
	})
	if installed != 1 || skipped != 0 || failed != 0 {
		t.Fatalf("atomic upgrade = (%d, %d, %d), want (1, 0, 0)", installed, skipped, failed)
	}
	upgraded, err := os.ReadFile(dst)
	if err != nil || !bytes.Contains(upgraded, []byte("x8 4.5.0")) {
		t.Fatalf("expected upgraded x8 payload at %s, err=%v", dst, err)
	}
}
