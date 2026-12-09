package setup_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/setup"
)

func buildTestSecListsTarGz(t *testing.T, topDir string, includeAllSentinels bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)

	// Mimic GitHub's pax_global_header at archive start.
	if err := tw.WriteHeader(&tar.Header{
		Name:     "pax_global_header",
		Typeflag: tar.TypeXGlobalHeader,
		Size:     0,
	}); err != nil {
		t.Fatal(err)
	}

	if err := tw.WriteHeader(&tar.Header{
		Name:     topDir + "/",
		Typeflag: tar.TypeDir,
		Mode:     0755,
	}); err != nil {
		t.Fatal(err)
	}

	files := map[string]string{
		"Discovery/DNS/subdomains-top1million-5000.txt": "www\napi\n",
		"Discovery/Web-Content/common.txt":              "admin\nlogin\n",
	}
	if includeAllSentinels {
		files["Discovery/Web-Content/burp-parameter-names.txt"] = "id\ntoken\n"
	}

	for rel, content := range files {
		data := []byte(content)
		if err := tw.WriteHeader(&tar.Header{
			Name:     topDir + "/" + rel,
			Typeflag: tar.TypeReg,
			Mode:     0644,
			Size:     int64(len(data)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newTestSecListsEnv(t *testing.T) (string, *setup.SetupLogger) {
	t.Helper()
	argusHome := t.TempDir()
	t.Setenv("ARGUS_HOME", argusHome)
	t.Setenv("HOME", t.TempDir())
	paths.ResetForTest()
	t.Cleanup(paths.ResetForTest)

	logger, err := setup.NewSetupLogger()
	if err != nil {
		t.Fatalf("NewSetupLogger failed: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	return argusHome, logger
}

func TestInstallSecListsSection_ArchiveSuccess(t *testing.T) {
	argusHome, logger := newTestSecListsEnv(t)
	archiveBytes := buildTestSecListsTarGz(t, "SecLists-master", true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(archiveBytes)
	}))
	defer srv.Close()

	restore := setup.SetSecListsConfigForTest(
		"https://invalid.example/SecLists.git",
		[]string{srv.URL + "/master.tar.gz"},
		30*time.Second,
		5*time.Second,
		10*time.Millisecond,
	)
	defer restore()

	ctx := &setup.SetupContext{
		Context: context.Background(),
		Config:  setup.RunConfig{Verbose: true},
		Logger:  logger,
	}

	installed, skipped, failed := setup.InstallSecListsSection(ctx)
	if installed != 1 || skipped != 0 || failed != 0 {
		t.Fatalf("InstallSecListsSection = (%d, %d, %d), want (1, 0, 0)", installed, skipped, failed)
	}

	localPath := filepath.Join(argusHome, "seclists")
	if !setup.HasCompleteSecLists(localPath) {
		t.Fatalf("expected complete SecLists at %s", localPath)
	}

	got, err := os.ReadFile(filepath.Join(localPath, "Discovery", "Web-Content", "common.txt"))
	if err != nil || string(got) != "admin\nlogin\n" {
		t.Fatalf("unexpected common.txt contents: %q, err=%v", string(got), err)
	}

	// Ensure no staging directories were left behind.
	entries, err := os.ReadDir(argusHome)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".seclists-stage-") {
			t.Errorf("leftover staging dir found: %s", e.Name())
		}
	}

	_ = logger.Close()
	logData, err := os.ReadFile(logger.Path())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logData), "--- [seclists (archive)] ---") || !strings.Contains(string(logData), "STATUS: SUCCESS") {
		t.Errorf("expected archive success in log, got:\n%s", string(logData))
	}
}

func TestInstallSecListsSection_Archive404FallsBackToSecondURL(t *testing.T) {
	argusHome, logger := newTestSecListsEnv(t)
	archiveBytes := buildTestSecListsTarGz(t, "SecLists-main", true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/master.tar.gz" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(archiveBytes)
	}))
	defer srv.Close()

	restore := setup.SetSecListsConfigForTest(
		"https://invalid.example/SecLists.git",
		[]string{srv.URL + "/master.tar.gz", srv.URL + "/main.tar.gz"},
		30*time.Second,
		5*time.Second,
		10*time.Millisecond,
	)
	defer restore()

	ctx := &setup.SetupContext{Context: context.Background(), Config: setup.RunConfig{Verbose: true}, Logger: logger}
	installed, skipped, failed := setup.InstallSecListsSection(ctx)
	if installed != 1 || skipped != 0 || failed != 0 {
		t.Fatalf("InstallSecListsSection = (%d, %d, %d), want (1, 0, 0)", installed, skipped, failed)
	}
	if !setup.HasCompleteSecLists(filepath.Join(argusHome, "seclists")) {
		t.Fatal("expected SecLists installed from fallback archive URL")
	}
}

func TestInstallSecListsSection_ArchiveEOFRetriesThenSucceeds(t *testing.T) {
	argusHome, logger := newTestSecListsEnv(t)
	archiveBytes := buildTestSecListsTarGz(t, "SecLists-master", true)

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			// Truncated gzip body simulates early EOF.
			_, _ = w.Write(archiveBytes[:len(archiveBytes)/2])
			return
		}
		_, _ = w.Write(archiveBytes)
	}))
	defer srv.Close()

	restore := setup.SetSecListsConfigForTest(
		"https://invalid.example/SecLists.git",
		[]string{srv.URL + "/master.tar.gz"},
		30*time.Second,
		5*time.Second,
		10*time.Millisecond,
	)
	defer restore()

	ctx := &setup.SetupContext{Context: context.Background(), Config: setup.RunConfig{Verbose: true}, Logger: logger}
	installed, skipped, failed := setup.InstallSecListsSection(ctx)
	if installed != 1 || skipped != 0 || failed != 0 {
		t.Fatalf("InstallSecListsSection = (%d, %d, %d), want (1, 0, 0)", installed, skipped, failed)
	}
	if attempts.Load() != 2 {
		t.Errorf("expected 2 attempts, got %d", attempts.Load())
	}
	if !setup.HasCompleteSecLists(filepath.Join(argusHome, "seclists")) {
		t.Fatal("expected SecLists installed after retry")
	}
}

func TestInstallSecListsSection_FallsBackToGitCloneWhenArchiveFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake git is POSIX-only")
	}

	argusHome, logger := newTestSecListsEnv(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
	}))
	defer srv.Close()

	fakeBin := t.TempDir()
	argsLog := filepath.Join(fakeBin, "git_args.txt")
	fakeGit := filepath.Join(fakeBin, "git")
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$@" > %q
dest=""
for a in "$@"; do dest="$a"; done
mkdir -p "$dest/Discovery/DNS" "$dest/Discovery/Web-Content"
printf 'www\n' > "$dest/Discovery/DNS/subdomains-top1million-5000.txt"
printf 'admin\n' > "$dest/Discovery/Web-Content/common.txt"
printf 'id\n' > "$dest/Discovery/Web-Content/burp-parameter-names.txt"
`, argsLog)
	if err := os.WriteFile(fakeGit, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	restore := setup.SetSecListsConfigForTest(
		"https://example.invalid/SecLists.git",
		[]string{srv.URL + "/master.tar.gz"},
		30*time.Second,
		5*time.Second,
		10*time.Millisecond,
	)
	defer restore()

	ctx := &setup.SetupContext{Context: context.Background(), Config: setup.RunConfig{Verbose: true}, Logger: logger}
	installed, skipped, failed := setup.InstallSecListsSection(ctx)
	if installed != 1 || skipped != 0 || failed != 0 {
		t.Fatalf("InstallSecListsSection = (%d, %d, %d), want (1, 0, 0)", installed, skipped, failed)
	}
	if !setup.HasCompleteSecLists(filepath.Join(argusHome, "seclists")) {
		t.Fatal("expected SecLists installed via git fallback")
	}

	recordedArgs, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	argsStr := string(recordedArgs)
	for _, want := range []string{"--depth", "--single-branch", "http.version=HTTP/1.1", "pack.threads=1", "pack.windowMemory=100m"} {
		if !strings.Contains(argsStr, want) {
			t.Errorf("expected git arg %q in %q", want, argsStr)
		}
	}
}

func TestInstallSecListsSection_RepairsBrokenLocalCopy(t *testing.T) {
	argusHome, logger := newTestSecListsEnv(t)

	// Create an incomplete SecLists directory (has Discovery/ but misses required wordlists).
	brokenDir := filepath.Join(argusHome, "seclists", "Discovery")
	if err := os.MkdirAll(brokenDir, 0755); err != nil {
		t.Fatal(err)
	}

	// First run with failing archive and empty PATH (no git): must fail instead of falsely skipping.
	srvFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srvFail.Close()

	t.Setenv("PATH", t.TempDir())
	restoreFail := setup.SetSecListsConfigForTest(
		"https://invalid.example/SecLists.git",
		[]string{srvFail.URL + "/master.tar.gz"},
		10*time.Second,
		2*time.Second,
		10*time.Millisecond,
	)
	ctx := &setup.SetupContext{Context: context.Background(), Config: setup.RunConfig{Verbose: true}, Logger: logger}
	installed, skipped, failed := setup.InstallSecListsSection(ctx)
	restoreFail()
	if installed != 0 || skipped != 0 || failed != 1 {
		t.Fatalf("expected failure on broken local copy when download fails, got (%d, %d, %d)", installed, skipped, failed)
	}

	// Second run with working archive repairs localPath cleanly.
	archiveBytes := buildTestSecListsTarGz(t, "SecLists-master", true)
	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(archiveBytes)
	}))
	defer srvOK.Close()

	restoreOK := setup.SetSecListsConfigForTest(
		"https://invalid.example/SecLists.git",
		[]string{srvOK.URL + "/master.tar.gz"},
		10*time.Second,
		2*time.Second,
		10*time.Millisecond,
	)
	defer restoreOK()

	installed, skipped, failed = setup.InstallSecListsSection(ctx)
	if installed != 1 || skipped != 0 || failed != 0 {
		t.Fatalf("expected repair install (1, 0, 0), got (%d, %d, %d)", installed, skipped, failed)
	}
	if !setup.HasCompleteSecLists(filepath.Join(argusHome, "seclists")) {
		t.Fatal("expected repaired complete SecLists")
	}
}

func TestInstallSecListsSection_ForceUpdatePreservesWorkingCopyOnFailure(t *testing.T) {
	argusHome, logger := newTestSecListsEnv(t)
	localPath := filepath.Join(argusHome, "seclists")

	for _, rel := range []string{
		filepath.Join("Discovery", "DNS", "subdomains-top1million-5000.txt"),
		filepath.Join("Discovery", "Web-Content", "common.txt"),
		filepath.Join("Discovery", "Web-Content", "burp-parameter-names.txt"),
	} {
		p := filepath.Join(localPath, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("existing\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	srvFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srvFail.Close()

	t.Setenv("PATH", t.TempDir())
	restore := setup.SetSecListsConfigForTest(
		"https://invalid.example/SecLists.git",
		[]string{srvFail.URL + "/master.tar.gz"},
		10*time.Second,
		2*time.Second,
		10*time.Millisecond,
	)
	defer restore()

	ctx := &setup.SetupContext{
		Context: context.Background(),
		Config:  setup.RunConfig{Verbose: true, ForceUpdate: true},
		Logger:  logger,
	}
	installed, skipped, failed := setup.InstallSecListsSection(ctx)
	if installed != 0 || skipped != 0 || failed != 1 {
		t.Fatalf("expected failure (0, 0, 1), got (%d, %d, %d)", installed, skipped, failed)
	}
	if !setup.HasCompleteSecLists(localPath) {
		t.Fatal("expected existing working SecLists copy to remain intact when --update fails")
	}
}

func TestExtractTarStripTopDir_RejectsUnsafePaths(t *testing.T) {
	cases := []struct {
		name     string
		typeflag byte
		linkname string
	}{
		{name: "SecLists-master/../../evil.txt", typeflag: tar.TypeReg},
		{name: "/etc/passwd", typeflag: tar.TypeReg},
		{name: "SecLists-master/Discovery/evil-link", typeflag: tar.TypeSymlink, linkname: "../../outside"},
		{name: "SecLists-master/Discovery/abs-link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			hdr := &tar.Header{
				Name:     tc.name,
				Typeflag: tc.typeflag,
				Linkname: tc.linkname,
				Mode:     0644,
			}
			if tc.typeflag == tar.TypeReg {
				hdr.Size = 3
			}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			if tc.typeflag == tar.TypeReg {
				if _, err := tw.Write([]byte("bad")); err != nil {
					t.Fatal(err)
				}
			}
			_ = tw.Close()

			destDir := t.TempDir()
			if err := setup.ExtractTarStripTopDir(context.Background(), &buf, destDir); err == nil {
				t.Fatalf("expected error for unsafe tar entry %q", tc.name)
			}
		})
	}
}

func TestSetupHTTPGetWithIdleTimeout_CancelsStalledStream(t *testing.T) {
	unblock := make(chan struct{})
	defer close(unblock)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("chunk1"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-unblock:
		}
	}))
	defer srv.Close()

	start := time.Now()
	resp, err := setup.SetupHTTPGetWithIdleTimeout(context.Background(), 10*time.Second, 150*time.Millisecond, srv.URL)
	if err != nil {
		t.Fatalf("SetupHTTPGetWithIdleTimeout failed: %v", err)
	}
	defer resp.Body.Close()

	_, readErr := io.ReadAll(resp.Body)
	elapsed := time.Since(start)
	if readErr == nil {
		t.Fatal("expected error when stream stalled")
	}
	if elapsed > 2*time.Second {
		t.Errorf("stalled stream took too long to cancel: %v", elapsed)
	}
}

func TestExtractTarStripTopDir_AllowsSafeLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink extraction test requires POSIX")
	}

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)

	data := []byte("hello")
	if err := tw.WriteHeader(&tar.Header{
		Name:     "SecLists-master/Discovery/common.txt",
		Typeflag: tar.TypeReg,
		Mode:     0644,
		Size:     int64(len(data)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(data); err != nil {
		t.Fatal(err)
	}

	if err := tw.WriteHeader(&tar.Header{
		Name:     "SecLists-master/Discovery/sym.txt",
		Typeflag: tar.TypeSymlink,
		Linkname: "common.txt",
	}); err != nil {
		t.Fatal(err)
	}

	if err := tw.WriteHeader(&tar.Header{
		Name:     "SecLists-master/Discovery/hard.txt",
		Typeflag: tar.TypeLink,
		Linkname: "SecLists-master/Discovery/common.txt",
	}); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()

	destDir := t.TempDir()
	if err := setup.ExtractTarStripTopDir(context.Background(), &buf, destDir); err != nil {
		t.Fatalf("ExtractTarStripTopDir failed: %v", err)
	}

	symTarget, err := os.Readlink(filepath.Join(destDir, "Discovery", "sym.txt"))
	if err != nil || symTarget != "common.txt" {
		t.Errorf("unexpected symlink: %q, err=%v", symTarget, err)
	}
	hardBytes, err := os.ReadFile(filepath.Join(destDir, "Discovery", "hard.txt"))
	if err != nil || string(hardBytes) != "hello" {
		t.Errorf("unexpected hardlink contents: %q, err=%v", string(hardBytes), err)
	}
}

func TestInstallSecListsSection_UpdateSkipsWhenETagMatches(t *testing.T) {
	argusHome, logger := newTestSecListsEnv(t)
	archiveBytes := buildTestSecListsTarGz(t, "SecLists-master", true)

	var gets, heads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"seclists-v123"`)
		if r.Method == http.MethodHead {
			heads.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		gets.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(archiveBytes)
	}))
	defer srv.Close()

	restore := setup.SetSecListsConfigForTest(
		"https://invalid.example/SecLists.git",
		[]string{srv.URL + "/master.tar.gz"},
		30*time.Second,
		5*time.Second,
		10*time.Millisecond,
	)
	defer restore()

	ctx := &setup.SetupContext{
		Context: context.Background(),
		Config:  setup.RunConfig{ForceUpdate: true},
		Logger:  logger,
	}
	installed, skipped, failed := setup.InstallSecListsSection(ctx)
	if installed != 1 || skipped != 0 || failed != 0 {
		t.Fatalf("initial install = (%d, %d, %d), want (1, 0, 0)", installed, skipped, failed)
	}

	revData, err := os.ReadFile(filepath.Join(argusHome, "seclists", setup.SecListsRevFileName))
	if err != nil || !strings.Contains(string(revData), `"seclists-v123"`) {
		t.Fatalf("expected revision stamp written cleanly, got %q (err=%v)", string(revData), err)
	}

	// Second ForceUpdate run must match ETag via HEAD and skip downloading again.
	installed, skipped, failed = setup.InstallSecListsSection(ctx)
	if installed != 0 || skipped != 1 || failed != 0 {
		t.Fatalf("up-to-date update = (%d, %d, %d), want (0, 1, 0)", installed, skipped, failed)
	}
	if gets.Load() != 1 || heads.Load() == 0 {
		t.Errorf("expected exactly 1 GET and >=1 HEAD request, got gets=%d heads=%d", gets.Load(), heads.Load())
	}
}

func TestInstallSecListsSection_UpdateSkipsSystemCopy(t *testing.T) {
	argusHome, _ := newTestSecListsEnv(t)

	// A complete SecLists outside ~/.argus, the way Kali and Arch ship it.
	external := filepath.Join(os.Getenv("HOME"), "SecLists")
	for _, rel := range []string{
		filepath.Join("Discovery", "DNS", "subdomains-top1million-5000.txt"),
		filepath.Join("Discovery", "Web-Content", "common.txt"),
		filepath.Join("Discovery", "Web-Content", "burp-parameter-names.txt"),
	} {
		full := filepath.Join(external, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("entry\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		http.Error(w, "should not be reached", http.StatusInternalServerError)
	}))
	defer srv.Close()

	restore := setup.SetSecListsConfigForTest(srv.URL+"/repo.git", []string{srv.URL + "/archive.tar.gz"}, time.Minute, 5*time.Second, 10*time.Millisecond)
	defer restore()

	installed, skipped, failed := setup.InstallSecListsSection(&setup.SetupContext{
		Context: context.Background(),
		Config:  setup.RunConfig{ForceUpdate: true},
	})
	if installed != 0 || skipped != 1 || failed != 0 {
		t.Fatalf("InstallSecListsSection = (%d, %d, %d), want (0, 1, 0)", installed, skipped, failed)
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("an externally managed SecLists must not trigger a ~1GB download, got %d request(s)", n)
	}
	if _, err := os.Stat(filepath.Join(argusHome, "seclists")); !os.IsNotExist(err) {
		t.Fatalf("~/.argus/seclists should not have been created, stat err: %v", err)
	}
}

func TestInstallSecListsSection_UpToDateWhenStampCameFromSecondURL(t *testing.T) {
	argusHome, _ := newTestSecListsEnv(t)
	localPath := filepath.Join(argusHome, "seclists")

	archive := buildTestSecListsTarGz(t, "SecLists-main", true)
	var firstHits, secondHits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/first.tar.gz" {
			atomic.AddInt32(&firstHits, 1)
			http.Error(w, "gone", http.StatusNotFound)
			return
		}
		atomic.AddInt32(&secondHits, 1)
		w.Header().Set("ETag", `"second-url-validator"`)
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(archive)
	}))
	defer srv.Close()

	restore := setup.SetSecListsConfigForTest(srv.URL+"/repo.git",
		[]string{srv.URL + "/first.tar.gz", srv.URL + "/second.tar.gz"},
		time.Minute, 5*time.Second, 10*time.Millisecond)
	defer restore()

	if _, _, failed := setup.InstallSecListsSection(&setup.SetupContext{Context: context.Background()}); failed != 0 {
		t.Fatalf("install reported %d failures", failed)
	}

	stamp, err := os.ReadFile(filepath.Join(localPath, setup.SecListsRevFileName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stamp), "#url=1") {
		t.Fatalf("the stamp must record which archive URL succeeded, got %q", stamp)
	}

	headsBefore := atomic.LoadInt32(&secondHits)
	if !setup.IsSecListsUpToDate(context.Background(), localPath) {
		t.Fatal("a copy downloaded from the second URL must be reported up-to-date")
	}
	if atomic.LoadInt32(&firstHits) != 1 {
		t.Fatalf("expected exactly 1 request to the 404ing first URL, got %d", firstHits)
	}
	if atomic.LoadInt32(&secondHits) <= headsBefore {
		t.Fatal("the up-to-date probe must re-check the URL the stamp came from, not always the first")
	}
}
