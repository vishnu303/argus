package runner_test

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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
