package setup

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/progress"
)

// minGoVersion is the minimum required minor version of Go 1.x (e.g. 26 for Go 1.26).
const minGoVersion = 26

// goArchSuffix maps runtime.GOARCH to the architecture suffix used in Go release packages.
// Bails on unsupported architectures.
func goArchSuffix() (string, error) {
	switch runtime.GOARCH {
	case "amd64", "arm64", "386":
		return runtime.GOARCH, nil
	default:
		return "", fmt.Errorf("unsupported Go architecture: %s", runtime.GOARCH)
	}
}

// checkGoVersion checks if go is in PATH and if its version is >= 1.minGoVersion.
func checkGoVersion() (bool, string) {
	path, err := exec.LookPath("go")
	if err != nil {
		return false, ""
	}
	cmd := exec.Command(path, "version")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return false, path
	}
	return parseGoVersion(out.String())
}

// parseGoVersion cleans and parses a Go version output string (e.g. "go version go1.26.1 linux/amd64").
func parseGoVersion(versionStr string) (bool, string) {
	fields := strings.Fields(versionStr)
	for _, f := range fields {
		if strings.HasPrefix(f, "go") && f != "go" {
			v := strings.TrimPrefix(f, "go")
			hasPreReleaseSuffix := false
			if idx := strings.IndexAny(v, "abcdefghijklmnopqrstuvwxyz"); idx >= 0 {
				hasPreReleaseSuffix = true
				v = v[:idx]
			}
			parts := strings.Split(v, ".")
			if len(parts) >= 2 {
				major, _ := strconv.Atoi(parts[0])
				minor, _ := strconv.Atoi(parts[1])
				if major > 1 || (major == 1 && minor > minGoVersion) || (major == 1 && minor == minGoVersion && !hasPreReleaseSuffix) {
					return true, f
				}
			}
			return false, f
		}
	}
	return false, ""
}

// ensureSystemGoOnPath checks if Go is installed under the user-local or system directory
// and adds it to the current process's PATH if found.
func ensureSystemGoOnPath() {
	if runtime.GOOS == "linux" {
		currentPath := os.Getenv("PATH")
		home, err := os.UserHomeDir()
		if err == nil {
			localGoBin := filepath.Join(home, ".local", "go", "bin")
			if !pathListContains(currentPath, localGoBin) {
				if _, err := os.Stat(filepath.Join(localGoBin, "go")); err == nil {
					currentPath = localGoBin + string(os.PathListSeparator) + currentPath
					_ = os.Setenv("PATH", currentPath)
				}
			}
		}

		usrGoBin := "/usr/local/go/bin"
		if !pathListContains(currentPath, usrGoBin) {
			if _, err := os.Stat(filepath.Join(usrGoBin, "go")); err == nil {
				currentPath = currentPath + string(os.PathListSeparator) + usrGoBin
				_ = os.Setenv("PATH", currentPath)
			}
		}
	}
}

// checkLatestGoVersion queries go.dev/VERSION?m=text and returns ("", false) on network/parse error.
func checkLatestGoVersion(ctx context.Context) (string, bool) {
	resp, err := setupHTTPGet(ctx, 15*time.Second, "https://go.dev/VERSION?m=text")
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return "", false
	}
	version := strings.TrimSpace(string(body))
	if idx := strings.Index(version, "\n"); idx >= 0 {
		version = strings.TrimSpace(version[:idx])
	}
	if !strings.HasPrefix(version, "go") {
		return "", false
	}
	return version, true
}

// downloadLatestGo fetches the latest Go version string from go.dev, falling back to go1.26.0 on failure.
func downloadLatestGo(ctx context.Context) string {
	progress.ItemPending("Checking latest Go version on go.dev...")
	if version, ok := checkLatestGoVersion(ctx); ok {
		progress.ItemOK(fmt.Sprintf("Latest Go version: %s", version))
		return version
	}
	progress.ItemInfo(fmt.Sprintf("Failed to check go.dev/VERSION (using go1.%d.0 as fallback)", minGoVersion))
	return fmt.Sprintf("go1.%d.0", minGoVersion)
}

// downloadTarball downloads the Go binary and its sha256 checksum from go.dev, verifies it,
// and saves the tarball to the destination path.
func downloadTarball(ctx context.Context, version, destPath string) error {
	arch, err := goArchSuffix()
	if err != nil {
		return err
	}

	url := fmt.Sprintf("https://go.dev/dl/%s.linux-%s.tar.gz", version, arch)
	checksumURL := url + ".sha256"

	progress.ItemPending(fmt.Sprintf("Downloading Go archive: %s", url))

	// Fetch checksum first
	checksumResp, err := setupHTTPGet(ctx, 10*time.Minute, checksumURL)
	if err != nil {
		return fmt.Errorf("failed to fetch Go checksum from %s: %w", checksumURL, err)
	}
	defer checksumResp.Body.Close()
	if checksumResp.StatusCode != http.StatusOK {
		return fmt.Errorf("bad status code from go.dev for checksum: %s", checksumResp.Status)
	}
	checksumBytes, err := io.ReadAll(io.LimitReader(checksumResp.Body, 1024))
	if err != nil {
		return fmt.Errorf("failed to read Go checksum body: %w", err)
	}
	expectedChecksum := string(checksumBytes)

	// Fetch tarball
	resp, err := setupHTTPGet(ctx, 10*time.Minute, url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("bad status code from go.dev: %s", resp.Status)
	}

	out, err := os.Create(destPath)
	if err != nil {
		return err
	}

	_, err = io.Copy(out, resp.Body)
	if err != nil {
		_ = out.Close()
		_ = os.Remove(destPath)
		return fmt.Errorf("failed to save Go archive: %w", err)
	}

	// Close exactly once and check the error. A deferred Close here would double-close
	// and mask the flush error that matters when the disk is full.
	if err := out.Close(); err != nil {
		_ = os.Remove(destPath)
		return fmt.Errorf("failed to close Go archive: %w", err)
	}

	// Verify checksum
	r, err := os.Open(destPath)
	if err != nil {
		return fmt.Errorf("failed to open downloaded archive for verification: %w", err)
	}
	defer r.Close()

	if err := verifySHA256(r, expectedChecksum); err != nil {
		_ = os.Remove(destPath) // clean up invalid download
		return fmt.Errorf("checksum verification failed: %w", err)
	}

	progress.ItemOK("Go archive downloaded and checksum verified successfully")
	return nil
}

// installGoBinary extracts the tarball into a temporary staging directory under ~/.local
// and atomically swaps it into ~/.local/go so failures preserve any working installation.
func installGoBinary(goCtx context.Context, ctx *SetupContext, tarPath string) error {
	progress.ItemPending("Extracting Go tarball to ~/.local...")

	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("failed to get user home directory: %w", err)
	}

	localDir := filepath.Join(home, ".local")
	if err := os.MkdirAll(localDir, 0755); err != nil {
		return fmt.Errorf("failed to create ~/.local directory: %w", err)
	}

	// Staging dirs are always leftovers from a crashed run. A .go-old-* backup may hold the
	// only working Go if a previous swap was interrupted, so reclaim it only when ~/.local/go is intact.
	removeOrphanedDirs(localDir, []string{".go-stage-*"}, nil)
	removeOrphanedDirs(localDir, []string{".go-old-*"}, func() bool {
		_, statErr := os.Stat(filepath.Join(localDir, "go", "bin", "go"))
		return statErr == nil
	})

	stageParent, err := os.MkdirTemp(localDir, ".go-stage-*")
	if err != nil {
		return fmt.Errorf("failed to create Go staging directory: %w", err)
	}
	defer os.RemoveAll(stageParent)

	if err := runSysCmd(goCtx, ctx, "tar", "-C", stageParent, "-xzf", tarPath); err != nil {
		return fmt.Errorf("tar extract failed: %w", err)
	}

	stagedGo := filepath.Join(stageParent, "go")
	if _, err := os.Stat(filepath.Join(stagedGo, "bin", "go")); err != nil {
		return fmt.Errorf("extracted archive missing bin/go: %w", err)
	}

	localGo := filepath.Join(localDir, "go")
	backupGo := ""
	if _, statErr := os.Stat(localGo); statErr == nil {
		backupGo = filepath.Join(localDir, fmt.Sprintf(".go-old-%d", time.Now().UnixNano()))
		if err := os.Rename(localGo, backupGo); err != nil {
			return fmt.Errorf("failed to stage old ~/.local/go: %w", err)
		}
	}

	if err := os.Rename(stagedGo, localGo); err != nil {
		if backupGo != "" {
			_ = os.Rename(backupGo, localGo)
		}
		return fmt.Errorf("failed to activate new ~/.local/go: %w", err)
	}
	if backupGo != "" {
		_ = os.RemoveAll(backupGo)
	}
	return nil
}

func isUserManagedGo() bool {
	goBin, err := exec.LookPath("go")
	if err != nil {
		return false
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	localGoDir := filepath.Clean(filepath.Join(home, ".local", "go")) + string(filepath.Separator)
	return strings.HasPrefix(filepath.Clean(goBin), localGoDir)
}

// ensureGoPATH adds ~/.local/go/bin to the configuration files of common shells.
func ensureGoPATH() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}

	comment := "# Go installation PATH"
	pathsToAdd := []string{
		`export PATH="$HOME/.local/go/bin:$PATH"`,
	}

	rcFiles := []string{
		filepath.Join(home, ".bashrc"),
		filepath.Join(home, ".zshrc"),
	}

	for _, rc := range rcFiles {
		if _, err := os.Stat(rc); os.IsNotExist(err) {
			continue
		}
		_, _ = appendLinesToFile(rc, pathsToAdd, comment)
	}

	// Fish shell support
	fishConfig := filepath.Join(home, ".config", "fish", "config.fish")
	if _, err := os.Stat(fishConfig); err == nil {
		fishPaths := []string{
			`fish_add_path -g $HOME/.local/go/bin`,
		}
		_, _ = appendLinesToFile(fishConfig, fishPaths, comment)
	}

	// Update PATH of the current running process so LookPath resolves immediately
	currentPath := os.Getenv("PATH")
	goBin := filepath.Join(home, ".local", "go", "bin")
	if !pathListContains(currentPath, goBin) {
		currentPath = goBin + string(os.PathListSeparator) + currentPath
		_ = os.Setenv("PATH", currentPath)
	}
}

// EnsureGoInstalled checks if Go runtime is ready and runs the installer if missing or old.
func EnsureGoInstalled(ctx *SetupContext) (bool, error) {
	return ensureGoInstalledWithCtx(setupCtx(ctx), ctx)
}

func ensureGoInstalledWithCtx(goCtx context.Context, ctx *SetupContext) (bool, error) {
	if runtime.GOOS != "linux" {
		return false, fmt.Errorf("automated Go installation is only supported on Linux")
	}

	ensureSystemGoOnPath()
	ok, currentVer := checkGoVersion()
	version := ""
	if ok {
		if ctx != nil && ctx.IsForceUpdate() {
			version = maybePlanGoUpgrade(goCtx, ctx, currentVer)
			if version == "" {
				return true, nil
			}
		} else {
			progress.ItemOK(fmt.Sprintf("Go is ready (version: %s)", currentVer))
			return true, nil
		}
	}

	if !ok {
		if currentVer != "" {
			progress.ItemInfo(fmt.Sprintf("Go version %s is too old (minimum required: Go 1.%d)", currentVer, minGoVersion))
		} else {
			progress.ItemInfo("Go is not installed on the system")
		}
		progress.ItemPending("Preparing Go installer...")
		version = downloadLatestGo(goCtx)
	}

	// Create temp folder inside user space to avoid global /tmp pollution or permissions issues
	tempDir := filepath.Join(paths.ArgusHome(), "temp")
	if err := os.MkdirAll(tempDir, 0755); err != nil {
		return false, fmt.Errorf("failed to create temp directory: %w", err)
	}
	tarPath := filepath.Join(tempDir, "go.tar.gz")
	defer os.Remove(tarPath)

	if err := downloadTarball(goCtx, version, tarPath); err != nil {
		return false, fmt.Errorf("download Go tarball failed: %w", err)
	}

	if err := installGoBinary(goCtx, ctx, tarPath); err != nil {
		return false, fmt.Errorf("install Go binary failed: %w", err)
	}

	ensureGoPATH()

	// Verify new Go path resolutions
	ensureSystemGoOnPath()
	okVerify, newVer := checkGoVersion()
	if !okVerify {
		return false, fmt.Errorf("Go installation completed but verification failed (version check resolved: %s)", newVer)
	}

	if currentVer != "" && currentVer != newVer {
		progress.ItemOK(fmt.Sprintf("Go updated (%s -> %s)", currentVer, newVer))
	} else {
		progress.ItemOK(fmt.Sprintf("Go version %s successfully installed", newVer))
	}
	return true, nil
}

func maybePlanGoUpgrade(goCtx context.Context, ctx *SetupContext, currentVer string) string {
	latestVer, ok := checkLatestGoVersion(goCtx)
	if !ok {
		progress.ItemOK(fmt.Sprintf("Go is ready (version: %s; could not reach go.dev)", currentVer))
		return ""
	}
	if latestVer == currentVer && !ctx.IsForceReinstall() {
		progress.ItemOK(fmt.Sprintf("Go is up-to-date (%s)", currentVer))
		return ""
	}
	if !isUserManagedGo() {
		if latestVer != currentVer {
			progress.ItemInfo(fmt.Sprintf("Go %s ready (latest on go.dev: %s; managed outside ~/.local/go)", currentVer, latestVer))
		} else if ctx.IsForceReinstall() {
			// --force would otherwise report "Go is ready" and hide that nothing was rebuilt.
			progress.ItemInfo(fmt.Sprintf("Go %s is managed outside ~/.local/go — not reinstalled by --force", currentVer))
		} else {
			progress.ItemOK(fmt.Sprintf("Go is ready (version: %s)", currentVer))
		}
		return ""
	}
	progress.ItemPending(fmt.Sprintf("Updating user-local Go (%s -> %s)...", currentVer, latestVer))
	return latestVer
}
