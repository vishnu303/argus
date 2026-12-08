package runner_test

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vishnu303/argus/pkg/runner"
)

func getTestCmd() string {
	if path, err := exec.LookPath("whoami"); err == nil {
		return path
	}
	if path, err := exec.LookPath("echo"); err == nil {
		return path
	}
	return "echo"
}

func TestNativeRunner_Success(t *testing.T) {
	run := runner.NewWithRetry("native", false, 0, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := getTestCmd()
	output, err := run.Run(ctx, cmd, nil)
	if err != nil {
		t.Fatalf("unexpected error running %s: %v", cmd, err)
	}

	if len(output) == 0 {
		t.Errorf("expected non-empty output from %s", cmd)
	}
}

func TestNativeRunner_RetryAndFailure(t *testing.T) {
	// NativeRunner with retries on a nonexistent command
	run := runner.NewWithRetry("native", false, 1, 10*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := run.Run(ctx, "nonexistent-command-xyz-12345", nil)
	if err == nil {
		t.Fatal("expected error running nonexistent command, got nil")
	}
}

func TestRunnerOptions(t *testing.T) {
	// Test that we can use options
	run := runner.NewWithRetry("native", true, 0, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := getTestCmd()
	_, err := run.Run(ctx, cmd, nil,
		runner.WithDir(t.TempDir()),
		runner.WithTimeout(2*time.Second),
		runner.WithEnv("TEST_VAR=true"),
	)
	if err != nil {
		t.Fatalf("unexpected error running %s with options: %v", cmd, err)
	}
}

func TestFormatRedactedCmdStr_MasksSecretsAndCapsStdin(t *testing.T) {
	longStdin := strings.Repeat("https://example.com/path\n", 30)
	opts := &runner.RunOptions{
		Stdin: func() io.Reader { return strings.NewReader(longStdin) },
	}
	got := runner.FormatRedactedCmdStr("CMD", "github-subdomains", []string{
		"-t", "ghp_supersecret12345",
		"-cookie", "session=abcd",
		"-H", "Authorization: Bearer my-secret-jwt",
		"-http-proxy", "http://alice:hunter2@proxy.local:8080",
	}, opts)

	for _, leaked := range []string{"ghp_supersecret12345", "session=abcd", "my-secret-jwt", "hunter2"} {
		if strings.Contains(got, leaked) {
			t.Errorf("expected secret %q to be redacted in %q", leaked, got)
		}
	}
	if !strings.Contains(got, "***") || !strings.Contains(got, "xxxxx") {
		t.Errorf("expected redacted placeholders (*** / xxxxx) in %q", got)
	}
	if !strings.Contains(got, "/* truncated */") {
		t.Errorf("expected stdin preview truncation marker in %q", got)
	}
}

func TestNativeRunner_PermanentErrorSkipsRetry(t *testing.T) {
	// RetryDelay is 2s: if permanent errors retried, this test would take >= 2s.
	run := runner.NewWithRetry("native", false, 2, 2*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	_, err := run.Run(ctx, "nonexistent-command-xyz-99999", nil)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error for missing binary, got nil")
	}
	if elapsed >= 1500*time.Millisecond {
		t.Errorf("expected missing binary not to sleep/retry, took %s", elapsed)
	}
}

func TestNativeRunner_StdoutFilterFile(t *testing.T) {
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	run := runner.NewWithRetry("native", false, 0, 0)
	outFile := filepath.Join(t.TempDir(), "filtered.txt")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	script := `printf "noise line\nhttps://example.com/one\n  \nhttp://example.com/two\nwarn: skip\n"`
	out, err := run.Run(ctx, shPath, []string{"-c", script},
		runner.WithStdoutFilterFile(outFile, func(line string) bool {
			return strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://")
		}),
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out != "" {
		t.Errorf("expected empty buffered stdout when WithStdoutFilterFile streams directly, got %q", out)
	}

	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("failed reading filtered file: %v", err)
	}
	got := string(data)
	want := "https://example.com/one\nhttp://example.com/two\n"
	if got != want {
		t.Errorf("filtered file = %q, want %q", got, want)
	}
}

func TestNativeRunner_TransientErrorRetriesAndSucceeds(t *testing.T) {
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	run := runner.NewWithRetry("native", false, 1, 10*time.Millisecond)
	marker := filepath.Join(t.TempDir(), "attempt_ok")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	script := `if [ -f "` + marker + `" ]; then echo recovered; else touch "` + marker + `"; exit 1; fi`
	out, err := run.Run(ctx, shPath, []string{"-c", script})
	if err != nil {
		t.Fatalf("expected transient exit-1 to recover on retry, got err=%v", err)
	}
	if strings.TrimSpace(out) != "recovered" {
		t.Errorf("expected 'recovered' output, got %q", out)
	}
}

func TestWithStdoutFilterFile_RetryPreservesAndMerges(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script test requires POSIX sh (run in WSL)")
	}

	tmpDir := t.TempDir()
	counterFile := filepath.Join(tmpDir, "count.txt")
	scriptPath := filepath.Join(tmpDir, "tool.sh")

	// Attempt 1 writes URL-A and exits 1; Attempt 2 writes URL-A (dup) + URL-B and exits 0.
	script := `#!/bin/sh
c=0
if [ -f "` + counterFile + `" ]; then
  c=$(cat "` + counterFile + `")
fi
c=$((c + 1))
echo "$c" > "` + counterFile + `"
if [ "$c" -eq 1 ]; then
  echo "https://a.example.com/one"
  exit 1
fi
echo "https://a.example.com/one"
echo "https://b.example.com/two"
exit 0
`
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatalf("failed to write test script: %v", err)
	}

	outFile := filepath.Join(tmpDir, "filtered.txt")
	nr := &runner.NativeRunner{MaxRetries: 1, RetryDelay: time.Millisecond}
	_, err := nr.Run(context.Background(), scriptPath, nil, runner.WithStdoutFilterFile(outFile, nil))
	if err != nil {
		t.Fatalf("expected retry attempt 2 to succeed, got err: %v", err)
	}

	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("failed to read filtered file: %v", err)
	}
	lines := strings.Fields(strings.TrimSpace(string(raw)))
	if len(lines) != 2 {
		t.Fatalf("expected 2 merged unique lines, got %d (%v)", len(lines), lines)
	}
	if lines[0] != "https://a.example.com/one" || lines[1] != "https://b.example.com/two" {
		t.Errorf("unexpected merged lines: %v", lines)
	}

	matches, _ := filepath.Glob(outFile + ".retry.*")
	if len(matches) != 0 {
		t.Errorf("expected retry temp files to be cleaned up, found: %v", matches)
	}
}

func TestWithStdoutFilterFile_RetryFailurePreservesAttempt1(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script test requires POSIX sh (run in WSL)")
	}

	tmpDir := t.TempDir()
	counterFile := filepath.Join(tmpDir, "count.txt")
	scriptPath := filepath.Join(tmpDir, "fail_tool.sh")

	// Attempt 1 writes URL-1 and exits 1; Attempt 2 writes nothing and exits 1.
	script := `#!/bin/sh
c=0
if [ -f "` + counterFile + `" ]; then
  c=$(cat "` + counterFile + `")
fi
c=$((c + 1))
echo "$c" > "` + counterFile + `"
if [ "$c" -eq 1 ]; then
  echo "https://keep.example.com/asset"
fi
exit 1
`
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatalf("failed to write test script: %v", err)
	}

	outFile := filepath.Join(tmpDir, "filtered.txt")
	nr := &runner.NativeRunner{MaxRetries: 1, RetryDelay: time.Millisecond}
	_, err := nr.Run(context.Background(), scriptPath, nil, runner.WithStdoutFilterFile(outFile, nil))
	if err == nil {
		t.Fatal("expected failing command to return error")
	}

	raw, readErr := os.ReadFile(outFile)
	if readErr != nil {
		t.Fatalf("failed to read filtered file: %v", readErr)
	}
	if got := strings.TrimSpace(string(raw)); got != "https://keep.example.com/asset" {
		t.Errorf("expected attempt 1 line to remain intact after failing retry, got %q", got)
	}
}

func TestTranslatePathsForDocker_RelativePathsAndPreserveDomains(t *testing.T) {
	tmp := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	// Create relative scan output dir matching target name (`example.com/`) plus relative wordlist/resolver files.
	if err := os.MkdirAll(filepath.Join("example.com", "intermediate_files"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("example.com", "intermediate_files", "subs.txt"), []byte("a.example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("words.txt", []byte("admin\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll("extra", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("extra", "resolvers.txt"), []byte("1.1.1.1\n"), 0644); err != nil {
		t.Fatal(err)
	}

	args := []string{
		"-d", "example.com",
		"-o", filepath.Join("example.com", "intermediate_files", "out.txt"),
		"-w", "./words.txt",
		"-r", "extra/resolvers.txt",
	}

	translated, extraMounts := runner.TranslatePathsForDocker(args, "example.com")
	if translated[1] != "example.com" {
		t.Errorf("expected bare domain after -d to stay untouched even when ./example.com/ dir exists, got %q", translated[1])
	}
	if translated[3] != "/data/intermediate_files/out.txt" {
		t.Errorf("expected relative output path translated to /data/..., got %q", translated[3])
	}
	if !strings.HasPrefix(translated[5], "/ext/") || !strings.HasSuffix(translated[5], "/words.txt") {
		t.Errorf("expected relative wordlist after -w mounted under /ext, got %q", translated[5])
	}
	if !strings.HasPrefix(translated[7], "/ext/") || !strings.HasSuffix(translated[7], "/resolvers.txt") {
		t.Errorf("expected relative resolver path mounted under /ext, got %q", translated[7])
	}
	if len(extraMounts) != 2 {
		t.Fatalf("expected 2 read-only extra mounts, got %d (%v)", len(extraMounts), extraMounts)
	}
}
