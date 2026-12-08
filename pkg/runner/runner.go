package runner

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vishnu303/argus/pkg/logger"
)

// Runner executes an external command, optionally with retries and a timeout.
type Runner interface {
	Run(ctx context.Context, command string, args []string, opts ...Option) (string, error)
}

// NativeRunner runs tools directly on the host.
type NativeRunner struct {
	Verbose    bool
	MaxRetries int           // number of retries on failure (0 = no retry)
	RetryDelay time.Duration // delay between retries
}

// DockerRunner runs tools inside Docker containers with path translation.
type DockerRunner struct {
	Verbose    bool
	MaxRetries int
	RetryDelay time.Duration
}

// RunOptions are per-run execution knobs set via Option funcs.
type RunOptions struct {
	Dir              string
	Env              []string
	Timeout          time.Duration // per-tool timeout (0 = use context timeout)
	Stdin            func() io.Reader
	NoRetry          bool              // if true, disables retries for this run
	StdoutFilterPath string            // if set, stream stdout line-by-line to this file in O(1) RAM
	StdoutFilter     func(string) bool // optional predicate for StdoutFilterPath (nil keeps all non-empty lines)
}

// Option configures one field of RunOptions.
type Option func(*RunOptions)

// WithDir sets the working directory for the command.
func WithDir(dir string) Option {
	return func(o *RunOptions) {
		o.Dir = dir
	}
}

// WithNoRetry disables the retry loop for this single run.
func WithNoRetry() Option {
	return func(o *RunOptions) {
		o.NoRetry = true
	}
}

// WithStdoutFilterFile streams process stdout line-by-line directly to path in
// O(1) memory, writing only trimmed non-empty lines for which keep returns true
// (or all non-empty lines when keep is nil). Partial lines written before a
// timeout or skip are preserved on disk.
func WithStdoutFilterFile(path string, keep func(string) bool) Option {
	return func(o *RunOptions) {
		o.StdoutFilterPath = path
		o.StdoutFilter = keep
	}
}

// WithTimeout sets a per-tool execution timeout.
func WithTimeout(d time.Duration) Option {
	return func(o *RunOptions) {
		o.Timeout = d
	}
}

// WithEnv appends environment variables (in "KEY=VALUE" form) to the
// command's environment. The variables are added on top of os.Environ().
func WithEnv(env ...string) Option {
	return func(o *RunOptions) {
		o.Env = append(o.Env, env...)
	}
}

// WithStdin buffers the contents of the given reader once and returns a factory
// that produces a fresh reader from that buffer on every retry attempt. A read
// failure is logged (the partial buffer is used) rather than silently swallowed.
func WithStdin(r io.Reader) Option {
	var buf []byte
	if r != nil {
		var readErr error
		buf, readErr = io.ReadAll(r)
		if readErr != nil {
			logger.Warning("runner: failed to buffer stdin: %v (using partial input)", readErr)
		}
	}
	return func(o *RunOptions) {
		o.Stdin = func() io.Reader {
			return bytes.NewReader(buf)
		}
	}
}

// defaultRetryDelay is used when RetryDelay is zero; matches config default RetryDelaySec.
const defaultRetryDelay = 3 * time.Second

// ── Shared retry logic ──────────────────────────────────────────────────────

// retryRun executes fn up to maxRetries+1 times, with delay between attempts.
// It respects context cancellation and logs retries via logger.Warning.
func retryRun(ctx context.Context, command string, maxRetries int, retryDelay time.Duration, fn func(context.Context, int) (string, error)) (string, error) {
	maxAttempts := maxRetries + 1
	if maxAttempts < 1 {
		maxAttempts = 1
	}

	var lastOut string
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		output, err := fn(ctx, attempt)
		if err == nil {
			return output, nil
		}

		lastOut = output
		lastErr = err

		// Don't retry on context cancellation (user pressed Ctrl+C) or permanent errors
		// (missing binary, invalid CLI flags, missing local files, unsupported Docker stub).
		if ctx.Err() != nil {
			return output, fmt.Errorf("cancelled: %w", err)
		}
		if isPermanentError(err) {
			return output, err
		}

		// Log retry
		if attempt < maxAttempts {
			delay := retryDelay
			if delay == 0 {
				delay = defaultRetryDelay
			}
			logger.Warning("[Retry %d/%d] %s failed: %v — retrying in %s...",
				attempt, maxAttempts, command, err, delay)

			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return lastOut, fmt.Errorf("cancelled: %w", lastErr)
			}
		}
	}

	// Preserve whatever output the final attempt produced instead of dropping it.
	return lastOut, lastErr
}

// executeWithRetry abstracts the option processing, per-tool timeout context creation,
// and retry loop execution shared by both NativeRunner and DockerRunner.
func executeWithRetry(ctx context.Context, command string, maxRetries int, retryDelay time.Duration, opts []Option, runOnceFn func(context.Context, *RunOptions) (string, error)) (string, error) {
	options := &RunOptions{}
	for _, o := range opts {
		o(options)
	}

	// Apply per-tool timeout if configured
	runCtx := ctx
	if options.Timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, options.Timeout)
		defer cancel()
	}

	actualMaxRetries := maxRetries
	if options.NoRetry {
		actualMaxRetries = 0
	}

	return retryRun(runCtx, command, actualMaxRetries, retryDelay, func(rCtx context.Context, attempt int) (string, error) {
		// On retries of a streaming tool (WithStdoutFilterFile), write to a sibling temp
		// file and merge unique lines afterward so a failed retry cannot truncate valid
		// lines streamed during an earlier attempt.
		if attempt > 1 && options.StdoutFilterPath != "" {
			tempPath := fmt.Sprintf("%s.retry.%d.tmp", options.StdoutFilterPath, attempt)
			attemptOpts := *options
			attemptOpts.StdoutFilterPath = tempPath
			out, err := runOnceFn(rCtx, &attemptOpts)
			reconcileRetryFilteredFile(options.StdoutFilterPath, tempPath)
			return out, err
		}
		return runOnceFn(rCtx, options)
	})
}

func reconcileRetryFilteredFile(primaryPath, retryPath string) {
	defer func() { _ = os.Remove(retryPath) }()

	retryInfo, err := os.Stat(retryPath)
	if err != nil || retryInfo.Size() == 0 {
		return
	}

	primaryInfo, err := os.Stat(primaryPath)
	if err != nil || primaryInfo.Size() == 0 {
		_ = os.Rename(retryPath, primaryPath)
		return
	}

	seen := make(map[string]struct{})
	var merged []string
	appendUnique := func(path string) error {
		f, openErr := os.Open(path)
		if openErr != nil {
			return openErr
		}
		defer f.Close()

		reader := bufio.NewReaderSize(f, 64*1024)
		for {
			lineBytes, readErr := readBoundedLine(reader)
			if len(lineBytes) > 0 {
				line := strings.TrimSpace(string(lineBytes))
				if line != "" {
					if _, exists := seen[line]; !exists {
						seen[line] = struct{}{}
						merged = append(merged, line)
					}
				}
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					break
				}
				return readErr
			}
		}
		return nil
	}

	if err := appendUnique(primaryPath); err != nil {
		return
	}
	if err := appendUnique(retryPath); err != nil {
		return
	}

	outFile, err := os.Create(primaryPath)
	if err != nil {
		return
	}
	w := bufio.NewWriterSize(outFile, 32*1024)
	for _, line := range merged {
		_, _ = w.WriteString(line + "\n")
	}
	_ = w.Flush()
	_ = outFile.Close()
}

// ── NativeRunner ────────────────────────────────────────────────────────────

func (r *NativeRunner) Run(ctx context.Context, command string, args []string, opts ...Option) (string, error) {
	return executeWithRetry(ctx, command, r.MaxRetries, r.RetryDelay, opts, func(rCtx context.Context, options *RunOptions) (string, error) {
		return r.runOnce(rCtx, command, args, options)
	})
}

func (r *NativeRunner) runOnce(ctx context.Context, command string, args []string, options *RunOptions) (string, error) {
	cmd := exec.CommandContext(ctx, command, args...)
	if options.Dir != "" {
		cmd.Dir = options.Dir
	}
	if len(options.Env) > 0 {
		cmd.Env = append(os.Environ(), options.Env...)
	}
	cmdStr := formatCmdStr(command, args, options)
	return executeCmd(ctx, cmd, command, cmdStr, options, r.Verbose)
}

// ── DockerRunner ────────────────────────────────────────────────────────────

func (r *DockerRunner) Run(ctx context.Context, command string, args []string, opts ...Option) (string, error) {
	return executeWithRetry(ctx, command, r.MaxRetries, r.RetryDelay, opts, func(rCtx context.Context, options *RunOptions) (string, error) {
		return r.runOnce(rCtx, command, args, options)
	})
}

func (r *DockerRunner) runOnce(ctx context.Context, command string, args []string, options *RunOptions) (string, error) {
	image := getDockerImage(command)
	if image == "alpine" {
		return "", fmt.Errorf("tool %q has no Docker image (runs as alpine stub); rerun with -m native for this step", command)
	}

	mountDir := options.Dir
	if mountDir == "" {
		mountDir, _ = os.Getwd()
	}
	if mountDir != "" {
		if absMount, err := filepath.Abs(mountDir); err == nil {
			mountDir = absMount
		}
	}
	translatedArgs, extraMounts := translatePathsForDocker(args, mountDir)

	// We do NOT use -t (tty) here because it messes up output capturing usually
	dockerArgs := []string{"run", "--rm", "-i"}

	// Mount the working directory
	dockerArgs = append(dockerArgs, "-v", fmt.Sprintf("%s:/data", mountDir))
	for _, m := range extraMounts {
		dockerArgs = append(dockerArgs, "-v", m)
	}
	dockerArgs = append(dockerArgs, "-w", "/data")

	// Mount nuclei config and templates if running nuclei in Docker
	if command == "nuclei" {
		if home, err := os.UserHomeDir(); err == nil {
			hostConfigDir := filepath.Join(home, ".config", "nuclei")
			hostTemplatesDir := filepath.Join(home, "nuclei-templates")
			// Create directories on host if they don't exist yet to prevent docker from creating them as root directories
			_ = os.MkdirAll(hostConfigDir, 0755)
			_ = os.MkdirAll(hostTemplatesDir, 0755)

			dockerArgs = append(dockerArgs, "-v", fmt.Sprintf("%s:/root/.config/nuclei", hostConfigDir))
			dockerArgs = append(dockerArgs, "-v", fmt.Sprintf("%s:/root/nuclei-templates", hostTemplatesDir))
		}
	}

	// Pass environment variables
	for _, env := range options.Env {
		dockerArgs = append(dockerArgs, "-e", env)
	}

	dockerArgs = append(dockerArgs, image)

	// For images that don't use ENTRYPOINT, the tool name must be passed as argv[0].
	if !isEntrypointImage(command) {
		dockerArgs = append(dockerArgs, command)
	}

	dockerArgs = append(dockerArgs, translatedArgs...)

	cmdStr := formatDockerCmdStr(command, dockerArgs, options)
	cmd := exec.CommandContext(ctx, "docker", dockerArgs...)
	return executeCmd(ctx, cmd, command, cmdStr, options, r.Verbose)
}

// ── Shared helpers ──────────────────────────────────────────────────────────

const (
	maxStdoutBufferBytes = 32 << 20 // 32 MiB cap for unstreamed stdout
	maxStderrBufferBytes = 1 << 20  // 1 MiB cap for stderr
	maxStreamLineBytes   = 4 << 20  // 4 MiB max single line when streaming
)

func executeCmd(ctx context.Context, cmd *exec.Cmd, command, cmdStr string, options *RunOptions, verbose bool) (string, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	logger.LogCommand(cmdStr)
	if verbose {
		logger.Command(cmdStr)
	}

	stdoutWriter, finalizeStdout, streamErr := setupStdoutSink(options)
	if streamErr != nil {
		return "", streamErr
	}

	stderr := &syncBuffer{maxBytes: maxStderrBufferBytes}
	cmd.Stdout = stdoutWriter
	cmd.Stderr = stderr
	if options != nil && options.Stdin != nil {
		cmd.Stdin = options.Stdin()
	}

	err := startAndWait(ctx, cmd)
	outStr, sinkErr := finalizeStdout()
	if err != nil {
		if ctx.Err() != nil {
			logger.LogToolSkipped(command, cmdStr)
		} else {
			logger.LogToolFailure(command, cmdStr, stderr.String(), err)
		}
		if verbose {
			logger.Debug("CMD Error: %v | Stderr: %s", err, stderr.String())
		}
		if stderr.Len() > 0 {
			return outStr, fmt.Errorf("%w: %s", err, stderr.String())
		}
		return outStr, err
	}
	if sinkErr != nil {
		return outStr, sinkErr
	}
	return outStr, nil
}

func setupStdoutSink(options *RunOptions) (io.Writer, func() (string, error), error) {
	if options == nil || options.StdoutFilterPath == "" {
		stdout := &syncBuffer{maxBytes: maxStdoutBufferBytes}
		return stdout, func() (string, error) { return stdout.String(), nil }, nil
	}

	outPath := options.StdoutFilterPath
	if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil {
		return nil, nil, err
	}
	outFile, err := os.Create(outPath)
	if err != nil {
		return nil, nil, err
	}

	pr, pw := io.Pipe()
	doneCh := make(chan error, 1)
	keep := options.StdoutFilter
	go func() {
		doneCh <- streamFilteredLines(pr, outFile, keep)
	}()

	var once sync.Once
	var streamErr error
	finalize := func() (string, error) {
		once.Do(func() {
			_ = pw.Close()
			streamErr = <-doneCh
			_ = pr.Close()
		})
		return "", streamErr
	}
	return pw, finalize, nil
}

// streamFilteredLines reads lines from r, trims whitespace, keeps non-empty lines
// accepted by keep (or all non-empty lines if keep is nil), and writes them to out.
// Buffered chunks are flushed periodically so skipped/timed-out runs retain partial data.
func streamFilteredLines(r io.Reader, out *os.File, keep func(string) bool) error {
	defer out.Close()
	reader := bufio.NewReaderSize(r, 64*1024)
	writer := bufio.NewWriterSize(out, 32*1024)

	written := 0
	for {
		lineBytes, readErr := readBoundedLine(reader)
		if len(lineBytes) > 0 {
			line := strings.TrimSpace(string(lineBytes))
			if line != "" && (keep == nil || keep(line)) {
				if _, wErr := writer.WriteString(line + "\n"); wErr != nil {
					return wErr
				}
				written++
				if written%32 == 0 {
					if fErr := writer.Flush(); fErr != nil {
						return fErr
					}
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			_ = writer.Flush()
			return readErr
		}
	}
	return writer.Flush()
}

// readBoundedLine reads up to '\n' or EOF, capping memory for pathological lines
// beyond maxStreamLineBytes by draining the remainder of that oversized line.
func readBoundedLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	oversized := false
	for {
		frag, err := r.ReadSlice('\n')
		if !oversized {
			if len(line)+len(frag) > maxStreamLineBytes {
				oversized = true
				line = nil
			} else {
				line = append(line, frag...)
			}
		}
		if err == nil {
			return line, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, err
		}
	}
}

func isPermanentError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return true
	}

	msg := strings.ToLower(err.Error())
	permanentMarkers := []string{
		"has no docker image",
		"executable file not found",
		"flag provided but not defined",
		"unknown flag",
		"unknown shorthand flag",
		"unrecognized option",
		"invalid option",
		"unknown option",
		"no such file or directory",
		"permission denied",
		"cannot connect to the docker daemon",
		"is the docker daemon running",
	}
	for _, marker := range permanentMarkers {
		if strings.Contains(msg, marker) {
			return true
		}
	}

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 2 {
		if strings.Contains(msg, "usage:") || strings.Contains(msg, "flag") || strings.Contains(msg, "option") {
			return true
		}
	}
	return false
}

// startAndWait ensures context cancellation terminates the entire process group,
// not just the top-level command. Many recon tools spawn child processes, and
// skip/cancel must tear those down so the workflow can advance immediately.
func startAndWait(ctx context.Context, cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		killProcessGroup(cmd)

		// Wait at most 2 seconds for process and its I/O to cleanly exit.
		// If child processes inherited stdout/stderr and didn't die from the group kill,
		// Wait() would block indefinitely. This prevents the hang.
		select {
		case err := <-done:
			if err == nil {
				return ctx.Err()
			}
			return err
		case <-time.After(2 * time.Second):
			return ctx.Err()
		}
	}
}

// syncBuffer is a mutex-guarded, optionally capacity-capped bytes.Buffer so
// lingering child I/O copy goroutines after cancellation cannot race with
// String()/Len() or exhaust host RAM on runaway process output.
type syncBuffer struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	maxBytes int
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.maxBytes > 0 {
		rem := b.maxBytes - b.buf.Len()
		if rem <= 0 {
			return len(p), nil
		}
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
			return len(p), nil
		}
	}
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}

	// Negative PID targets the entire process group created via Setpgid.
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		_ = cmd.Process.Kill()
	}
}

// ── Docker image registry ────────────────────────────────────────────────────
//
// Single lookup table for tool → Docker image + entry-point flag.
// Tools without an official Docker image use "alpine" as a fallback,
// meaning they won't work in Docker mode. These are tagged with a comment
// so operators can supply custom images via config override.

type dockerImageInfo struct {
	Image      string // Docker Hub image name
	Entrypoint bool   // true if the image uses ENTRYPOINT (don't pass tool name)
}

var dockerImages = map[string]dockerImageInfo{
	// Project Discovery tools — all use ENTRYPOINT
	"subfinder":  {"projectdiscovery/subfinder", true},
	"nuclei":     {"projectdiscovery/nuclei", true},
	"httpx":      {"projectdiscovery/httpx", true},
	"naabu":      {"projectdiscovery/naabu", true},
	"dnsx":       {"projectdiscovery/dnsx", true},
	"katana":     {"projectdiscovery/katana", true},
	"tlsx":       {"projectdiscovery/tlsx", true},
	"uncover":    {"projectdiscovery/uncover", true},
	"shuffledns": {"projectdiscovery/shuffledns", true},

	// Third-party tools with ENTRYPOINT
	"amass":  {"caffix/amass", true},
	"ffuf":   {"ffuf/ffuf", true},
	"dalfox": {"hahwul/dalfox", true},

	// Third-party tools WITHOUT ENTRYPOINT (need command passed)
	"assetfinder":       {"tomnomnom/assetfinder", false},
	"gau":               {"sxcurity/gau", false},
	"waybackurls":       {"sxcurity/waybackurls", false},
	"metabigor":         {"j3ssie/metabigor", false},
	"gospider":          {"jaeles-project/gospider", false},
	"github-subdomains": {"gwen001/github-subdomains", false},

	// No official Docker image — alpine fallback rejected loudly by DockerRunner
	"jsluice":    {"alpine", false}, // Go AST analyzer — no official image
	"sublist3r":  {"alpine", false}, // Python script — no official image
	"cloud_enum": {"alpine", false}, // Python script — no official image
	"massdns":    {"alpine", false}, // compiled from source
	"anew":       {"alpine", false}, // tiny Go binary — unlikely to need Docker
	"gf":         {"alpine", false}, // tiny Go binary — unlikely to need Docker
	"x8":         {"alpine", false}, // Rust binary — no official Docker image
	"mubeng":     {"alpine", false}, // Go binary — no official Docker image
}

func getDockerImage(tool string) string {
	if info, ok := dockerImages[tool]; ok {
		return info.Image
	}
	logger.Warning("runner: no docker image registered for %q — using alpine fallback (likely won't work)", tool)
	return "alpine"
}

func isEntrypointImage(tool string) bool {
	if info, ok := dockerImages[tool]; ok {
		return info.Entrypoint
	}
	return false
}

// NewWithRetry creates a runner with retry logic for the given execution mode
// ("native" or "docker").
func NewWithRetry(mode string, verbose bool, maxRetries int, retryDelay time.Duration) Runner {
	if mode == "docker" {
		return &DockerRunner{Verbose: verbose, MaxRetries: maxRetries, RetryDelay: retryDelay}
	}
	return &NativeRunner{Verbose: verbose, MaxRetries: maxRetries, RetryDelay: retryDelay}
}

func translatePathsForDocker(args []string, hostDir string) ([]string, []string) {
	if hostDir == "" {
		return args, nil
	}
	hostDirClean := filepath.Clean(hostDir)
	if absHost, err := filepath.Abs(hostDirClean); err == nil {
		hostDirClean = absHost
	}
	hostDirNormalized := strings.ReplaceAll(hostDirClean, "\\", "/")

	translated := make([]string, len(args))
	var extraMounts []string
	extMap := make(map[string]string)

	for i, arg := range args {
		prevArg := ""
		if i > 0 {
			prevArg = args[i-1]
		}
		candidate := resolveDockerArgPath(arg, prevArg)
		if candidate == "" {
			translated[i] = arg
			continue
		}
		argNormalized := strings.ReplaceAll(candidate, "\\", "/")

		if len(argNormalized) >= len(hostDirNormalized) {
			argPrefix := argNormalized[:len(hostDirNormalized)]
			if strings.EqualFold(argPrefix, hostDirNormalized) &&
				(len(argNormalized) == len(hostDirNormalized) || argNormalized[len(hostDirNormalized)] == '/') {
				rel := argNormalized[len(hostDirNormalized):]
				translated[i] = "/data" + rel
				continue
			}
		}

		// Mount external existing files/dirs outside mountDir (wordlists, resolvers, temp JS files) read-only.
		clean := filepath.Clean(candidate)
		if containerPath, ok := extMap[clean]; ok {
			translated[i] = containerPath
			continue
		}
		info, err := os.Stat(clean)
		if err == nil && (filepath.IsAbs(arg) || !info.IsDir()) {
			containerPath := fmt.Sprintf("/ext/%d/%s", len(extMap), filepath.Base(clean))
			extMap[clean] = containerPath
			extraMounts = append(extraMounts, fmt.Sprintf("%s:%s:ro", clean, containerPath))
			translated[i] = containerPath
			continue
		}

		translated[i] = arg
	}
	return translated, extraMounts
}

var dockerPathFlags = map[string]bool{
	"-l": true, "--list": true, "-list": true,
	"-w": true, "--wordlist": true, "-wordlist": true,
	"-r": true, "-rl": true, "--resolvers": true,
	"-o": true, "--output": true, "-oJ": true, "-json": true,
	"-pc": true, "-provider-config": true,
	"-c": true, "-config": true,
}

func resolveDockerArgPath(arg, prevArg string) string {
	if arg == "" || strings.HasPrefix(arg, "-") || strings.Contains(arg, "://") {
		return ""
	}
	if filepath.IsAbs(arg) {
		return filepath.Clean(arg)
	}
	if !strings.ContainsAny(arg, `/\`) && !dockerPathFlags[prevArg] {
		return ""
	}
	abs, err := filepath.Abs(arg)
	if err != nil {
		return ""
	}
	return abs
}

func formatCmdStr(command string, args []string, options *RunOptions) string {
	return formatRedactedCmdStr(command, command, args, options)
}

func formatDockerCmdStr(command string, dockerArgs []string, options *RunOptions) string {
	return formatRedactedCmdStr("DOCKER", command, dockerArgs, options)
}

const maxStdinLogBytes = 256

func formatRedactedCmdStr(prefix, command string, args []string, options *RunOptions) string {
	redacted := redactSensitiveArgs(command, args)
	quotedArgs := make([]string, len(redacted))
	for i, arg := range redacted {
		if strings.Contains(arg, " ") || strings.Contains(arg, "\t") {
			quotedArgs[i] = fmt.Sprintf("%q", arg)
		} else {
			quotedArgs[i] = arg
		}
	}

	rawCmd := prefix
	if len(quotedArgs) > 0 {
		rawCmd = prefix + " " + strings.Join(quotedArgs, " ")
	}

	if options != nil && options.Stdin != nil {
		if r := options.Stdin(); r != nil {
			limited := io.LimitReader(r, maxStdinLogBytes+1)
			b, err := io.ReadAll(limited)
			if err == nil {
				truncated := len(b) > maxStdinLogBytes
				if truncated {
					b = b[:maxStdinLogBytes]
				}
				stdinContent := strings.TrimSuffix(string(b), "\n")
				if stdinContent == "" && !truncated {
					return "echo '' | " + rawCmd
				}
				if truncated || strings.Contains(stdinContent, "\n") {
					return fmt.Sprintf("printf %q /* truncated */ | %s", stdinContent, rawCmd)
				}
				return fmt.Sprintf("echo %q | %s", stdinContent, rawCmd)
			}
		}
		return "echo '' | " + rawCmd
	}

	return rawCmd
}

func redactSensitiveArgs(command string, args []string) []string {
	out := make([]string, len(args))
	copy(out, args)

	redactNext := ""
	for i, arg := range out {
		if redactNext != "" {
			out[i] = maskSecretFlagValue(redactNext, arg)
			redactNext = ""
			continue
		}

		if k, v, hasEq := strings.Cut(arg, "="); hasEq {
			if kind := sensitiveFlagKind(command, k); kind != "" {
				out[i] = k + "=" + maskSecretFlagValue(kind, v)
			}
			continue
		}

		if kind := sensitiveFlagKind(command, arg); kind != "" {
			redactNext = kind
		}
	}
	return out
}

func sensitiveFlagKind(command, flag string) string {
	switch strings.ToLower(flag) {
	case "-t":
		if strings.EqualFold(filepath.Base(command), "github-subdomains") {
			return "token"
		}
	case "-cookie", "--cookie", "-c":
		if strings.EqualFold(flag, "-c") {
			// -c is concurrency in nuclei/httpx/naabu/katana; only --cookie/-cookie carries cookies.
			return ""
		}
		return "secret"
	case "-h", "--header":
		// -h is help on some CLIs; Argus tools pass HTTP headers with -H / --header.
		if flag == "-h" {
			return ""
		}
		return "header"
	case "-proxy", "--proxy", "-http-proxy", "--http-proxy", "-x":
		return "proxy"
	}
	return ""
}

func maskSecretFlagValue(kind, val string) string {
	switch kind {
	case "header":
		name, _, ok := strings.Cut(val, ":")
		if !ok {
			return "***"
		}
		lower := strings.ToLower(strings.TrimSpace(name))
		if lower == "authorization" || lower == "cookie" || lower == "proxy-authorization" ||
			strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "key") || strings.Contains(lower, "auth") {
			return name + ": ***"
		}
		return val
	case "proxy":
		if u, err := url.Parse(val); err == nil && u.User != nil {
			return u.Redacted()
		}
		return val
	default:
		return "***"
	}
}
