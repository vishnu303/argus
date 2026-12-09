// Package setup orchestrates installation of all argus dependency tools.
package setup

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/vishnu303/argus/pkg/progress"
)

const (
	x8Version       = "v4.3.0"
	x8MinBinarySize = 500000 // 500 KB minimum binary size check
)

var (
	x8LatestAPIURL   = "https://api.github.com/repos/Sh1Yo/x8/releases/latest"
	x8ReleaseBaseURL = "https://github.com/Sh1Yo/x8/releases/download"
	x8SemverRe       = regexp.MustCompile(`v?(\d+\.\d+\.\d+)`)
)

// installX8Section checks and installs or updates x8 cleanly without overwriting working binaries on failure.
func installX8Section(ctx *SetupContext) (installed, skipped, failed int) {
	ctx.SectionHeader("Rust Tools (x8)", "parameter discovery tool")

	if !ctx.IsForceUpdate() {
		if _, err := exec.LookPath("x8"); err == nil {
			progress.ItemOK("Already installed")
			return 0, 1, 0
		}
	}

	targetTag, online := resolveLatestX8Tag(ctx)
	if ctx.IsForceUpdate() && !ctx.IsForceReinstall() {
		if _, err := exec.LookPath("x8"); err == nil {
			if !online {
				// resolveLatestX8Tag falls back to a hardcoded pin on any API failure,
				// including a 403 rate limit. Installing that pin could silently
				// downgrade a newer binary, so keep what is already there.
				progress.ItemInfo("Could not reach the x8 releases API — keeping the installed x8")
				logSetupEvent(ctx, "x8", "release lookup failed; kept installed binary instead of installing the pinned "+x8Version, nil)
				return 0, 1, 0
			}
			if cur := installedX8Version(setupCtx(ctx)); cur != "" && normalizeSemverCore(cur) == normalizeSemverCore(targetTag) {
				progress.ItemOK(fmt.Sprintf("x8 (%s — up-to-date)", targetTag))
				return 0, 1, 0
			}
		}
	}

	home, err := os.UserHomeDir()
	if err != nil {
		progress.ItemFail("x8", "failed to find user home dir: "+err.Error())
		return 0, 0, 1
	}
	localDir := filepath.Join(home, ".local")
	binDir := filepath.Join(localDir, "bin")
	dst := filepath.Join(binDir, "x8")

	if err := os.MkdirAll(binDir, 0755); err != nil {
		progress.ItemFail("x8", "failed to create local bin dir: "+err.Error())
		return 0, 0, 1
	}

	tracker := startSectionTracker(ctx, 1)
	tracker.Start("installing x8")

	if tryInstallPrecompiledX8(ctx, binDir, dst, targetTag) {
		tracker.Complete("installing x8")
		tracker.StopSpinner()
		return 1, 0, 0
	}

	// Fallback to Cargo install (--force overwrites existing binary when updating)
	cargoArgs := []string{"install", "x8", "--root", localDir}
	if ctx.IsForceUpdate() {
		cargoArgs = []string{"install", "x8", "--force", "--root", localDir}
	}
	if err := ctx.RunCommand("x8 (cargo install)", "cargo", cargoArgs...); err != nil {
		tracker.Fail("installing x8", err.Error())
		tracker.StopSpinner()
		return 0, 0, 1
	}

	tracker.Complete("installing x8")
	tracker.StopSpinner()
	return 1, 0, 0
}

func tryInstallPrecompiledX8(ctx *SetupContext, binDir, dst, tag string) bool {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return false
	}
	downloadURL := fmt.Sprintf("%s/%s/x86_64-linux-x8.gz", strings.TrimRight(x8ReleaseBaseURL, "/"), tag)
	tmpFile, err := os.CreateTemp(binDir, ".x8.tmp.*")
	if err != nil {
		return false
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	defer os.Remove(tmpPath)

	if err := downloadAndDecompressGzip(ctx, downloadURL, tmpPath); err != nil {
		logSetupEvent(ctx, "x8 (release)", fmt.Sprintf("URL: %s; falling back to Cargo", downloadURL), err)
		return false
	}
	if info, statErr := os.Stat(tmpPath); statErr != nil || info.Size() < x8MinBinarySize {
		logSetupEvent(ctx, "x8 (release)", fmt.Sprintf("staged binary too small or unreadable at %s", tmpPath), statErr)
		return false
	}
	if err := os.Chmod(tmpPath, 0755); err != nil {
		return false
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		logSetupEvent(ctx, "x8 (release)", fmt.Sprintf("atomic replace failed for %s", dst), err)
		return false
	}
	logSetupEvent(ctx, "x8 (release)", fmt.Sprintf("Tag: %s\nURL: %s\nDestination: %s", tag, downloadURL, dst), nil)
	return true
}

func resolveLatestX8Tag(ctx *SetupContext) (string, bool) {
	reqCtx, cancel := context.WithTimeout(setupCtx(ctx), 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, x8LatestAPIURL, nil)
	if err != nil {
		return x8Version, false
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := setupHTTPClient(15 * time.Second).Do(req)
	if err != nil {
		return x8Version, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return x8Version, false
	}
	var payload struct {
		TagName string `json:"tag_name"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&payload) != nil || strings.TrimSpace(payload.TagName) == "" {
		return x8Version, false
	}
	return strings.TrimSpace(payload.TagName), true
}

func installedX8Version(ctx context.Context) string {
	vCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(vCtx, "x8", "--version")
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return ""
	}
	return normalizeSemverCore(out.String())
}

func normalizeSemverCore(raw string) string {
	m := x8SemverRe.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

// downloadAndDecompressGzip downloads a gzipped file and extracts it to destination.
func downloadAndDecompressGzip(ctx *SetupContext, url, dst string) error {
	resp, err := setupHTTPGet(setupCtx(ctx), 5*time.Minute, url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("bad status code: %s", resp.Status)
	}

	gr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	defer gr.Close()

	// Clean up partial file on write error
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}

	_, err = io.Copy(out, gr)
	if err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return fmt.Errorf("failed to close file: %w", err)
	}
	return nil
}
