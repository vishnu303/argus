// Package setup orchestrates installation of all argus dependency tools.
package setup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/progress"
)

var (
	secListsRepoURL     = "https://github.com/danielmiessler/SecLists.git"
	secListsArchiveURLs = []string{
		"https://github.com/danielmiessler/SecLists/archive/refs/heads/master.tar.gz",
		"https://github.com/danielmiessler/SecLists/archive/refs/heads/main.tar.gz",
	}
	secListsTimeout        = 30 * time.Minute
	secListsIdleTimeout    = 90 * time.Second
	secListsRetryDelay     = 3 * time.Second
	secListsArchiveRetries = 2
	secListsCloneRetries   = 2
)

var errArchiveNotFound = errors.New("seclists archive not found")

// secListsSentinelFiles are core wordlists used by Argus workflows; requiring them
// prevents interrupted downloads or clones from passing completeness checks.
var secListsSentinelFiles = []string{
	filepath.Join("Discovery", "DNS", "subdomains-top1million-5000.txt"),
	filepath.Join("Discovery", "Web-Content", "common.txt"),
	filepath.Join("Discovery", "Web-Content", "burp-parameter-names.txt"),
}

const secListsRevFile = ".argus-seclists-rev"

// secListsURLSuffix records which archive URL produced a revision stamp, so the up-to-date
// probe compares against that same URL instead of always the first one. Stamps written
// before this existed carry no suffix and default to index 0, so they keep matching.
const secListsURLSuffix = "#url="

// installSecListsSection installs or updates SecLists wordlists in ~/.argus/seclists.
// It skips installation if valid SecLists wordlists are already available (unless --update is set),
// and in --update mode skips re-downloading 1GB+ if the upstream revision stamp already matches.
func installSecListsSection(ctx *SetupContext) (installed, skipped, failed int) {
	ctx.SectionHeader("Wordlists (SecLists)", "")

	argusHome := paths.ArgusHome()
	localPath := filepath.Join(argusHome, "seclists")

	// Staging dirs are always leftovers from a crashed run. A backup dir may hold the only
	// complete copy when a swap was interrupted, so reclaim it only once the live install checks out.
	removeOrphanedDirs(argusHome, []string{".seclists-stage-*"}, nil)
	if n := removeOrphanedDirs(argusHome, []string{"seclists.old-*"}, func() bool { return hasCompleteSecLists(localPath) }); n > 0 {
		logSetupEvent(ctx, "seclists (cleanup)", fmt.Sprintf("reclaimed %d orphaned backup directory(ies)", n), nil)
	}

	basePath := config.ResolveSecListsBase()

	// Accept a complete copy found anywhere when not updating, and always accept a
	// complete copy that argus does not manage (e.g. Kali's /usr/share/wordlists/seclists).
	// Without the second half, --update re-downloaded ~1GB next to an untouched system copy.
	if basePath != "" && hasCompleteSecLists(basePath) && (!ctx.IsForceUpdate() || basePath != localPath) {
		progress.ItemOK(fmt.Sprintf("Already installed at %s", basePath))
		return 0, 1, 0
	}

	if ctx.IsForceUpdate() && !ctx.IsForceReinstall() && isSecListsUpToDate(setupCtx(ctx), localPath) {
		revLabel := strings.TrimPrefix(readSecListsRev(localPath), "git:")
		revLabel = strings.TrimPrefix(revLabel, "etag:")
		revLabel, _, _ = strings.Cut(revLabel, secListsURLSuffix)
		progress.ItemOK(fmt.Sprintf("SecLists (%s — up-to-date)", shortRev(revLabel)))
		return 0, 1, 0
	}

	tracker := startSectionTracker(ctx, 1)
	tracker.Start("seclists")

	if err := os.MkdirAll(argusHome, 0755); err != nil {
		tracker.Fail("seclists", err.Error())
		tracker.StopSpinner()
		return 0, 0, 1
	}

	if ctx.IsForceUpdate() {
		for _, sysPath := range []string{"/usr/share/seclists", "/usr/share/wordlists/seclists"} {
			if info, err := os.Stat(sysPath); err == nil && info.IsDir() {
				progress.ItemInfo(fmt.Sprintf("Warning: System SecLists copy at %s is left untouched by update. Run apt/pacman update to update it.", sysPath))
			}
		}
	}

	// Remove any broken/partial local copy up front to reclaim disk space before downloading.
	// When updating an intact local copy, keep it until the new staging dir is verified.
	if !hasCompleteSecLists(localPath) {
		_ = os.RemoveAll(localPath)
	}

	// Stage inside ~/.argus on the same filesystem so swap is atomic and /tmp tmpfs cannot fill up.
	stageParent, err := os.MkdirTemp(argusHome, ".seclists-stage-*")
	if err != nil {
		tracker.Fail("seclists", err.Error())
		tracker.StopSpinner()
		return 0, 0, 1
	}
	defer os.RemoveAll(stageParent)

	stageDir := filepath.Join(stageParent, "seclists")

	if err := acquireSecLists(ctx, stageDir); err != nil {
		tracker.Fail("seclists", err.Error())
		tracker.StopSpinner()
		return 0, 0, 1
	}

	if err := swapSecListsDir(stageDir, localPath); err != nil {
		tracker.Fail("seclists", err.Error())
		tracker.StopSpinner()
		return 0, 0, 1
	}

	tracker.Complete("seclists")
	tracker.StopSpinner()
	return 1, 0, 0
}

func acquireSecLists(ctx *SetupContext, stageDir string) error {
	parentCtx := setupCtx(ctx)
	revStamp, archiveErr := installSecListsFromArchive(parentCtx, ctx, stageDir)
	if archiveErr == nil {
		if revStamp == "" {
			if gitSHA := resolveRemoteGitHEAD(parentCtx, secListsRepoURL); gitSHA != "" {
				revStamp = "git:" + gitSHA
			}
		}
		writeSecListsRev(stageDir, revStamp)
		return nil
	}
	if parentCtx.Err() != nil {
		return archiveErr
	}

	if ctx != nil && ctx.Logger != nil {
		ctx.Logger.Write("SecLists archive download failed (%v); falling back to git clone", archiveErr)
	}

	cloneErr := installSecListsGitClone(parentCtx, ctx, stageDir)
	if cloneErr == nil {
		if sha := readLocalGitHEAD(stageDir); sha != "" {
			writeSecListsRev(stageDir, "git:"+sha)
		}
		return nil
	}
	return fmt.Errorf("archive failed (%w); git clone fallback failed (%v)", archiveErr, cloneErr)
}

func isSecListsUpToDate(ctx context.Context, localPath string) bool {
	if !hasCompleteSecLists(localPath) {
		return false
	}
	localRev := readSecListsRev(localPath)
	if localRev == "" {
		return false
	}
	if expectedSHA, ok := strings.CutPrefix(localRev, "git:"); ok && expectedSHA != "" {
		return resolveRemoteGitHEAD(ctx, secListsRepoURL) == expectedSHA
	}
	if expectedTag, ok := strings.CutPrefix(localRev, "etag:"); ok && expectedTag != "" {
		idx := 0
		if value, suffix, found := strings.Cut(expectedTag, secListsURLSuffix); found {
			expectedTag = value
			if n, convErr := strconv.Atoi(suffix); convErr == nil && n >= 0 && n < len(secListsArchiveURLs) {
				idx = n
			}
		}
		return fetchArchiveETag(ctx, idx) == expectedTag
	}
	return false
}

// fetchArchiveETag probes the archive URL that produced a stamp. Comparing a stamp taken
// from the second URL against the first one's validator can never match, which would force
// a full re-download on every update.
func fetchArchiveETag(ctx context.Context, idx int) string {
	if idx < 0 || idx >= len(secListsArchiveURLs) {
		idx = 0
	}
	headCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(headCtx, http.MethodHead, secListsArchiveURLs[idx], nil)
	if err != nil {
		return ""
	}
	resp, err := setupHTTPClient(15 * time.Second).Do(req)
	if err != nil {
		return ""
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	if etag := strings.TrimSpace(resp.Header.Get("ETag")); etag != "" {
		return etag
	}
	return strings.TrimSpace(resp.Header.Get("Last-Modified"))
}

func readSecListsRev(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, secListsRevFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func writeSecListsRev(dir, rev string) {
	rev = strings.TrimSpace(rev)
	if rev == "" {
		return
	}
	_ = os.WriteFile(filepath.Join(dir, secListsRevFile), []byte(rev+"\n"), 0644)
}

func installSecListsFromArchive(parentCtx context.Context, ctx *SetupContext, stageDir string) (string, error) {
	var lastErr error
	for idx, archiveURL := range secListsArchiveURLs {
		for attempt := 1; attempt <= secListsArchiveRetries; attempt++ {
			if err := parentCtx.Err(); err != nil {
				return "", err
			}
			_ = os.RemoveAll(stageDir)
			if err := os.MkdirAll(stageDir, 0755); err != nil {
				return "", err
			}

			revStamp, err := downloadAndExtractSecListsArchive(parentCtx, archiveURL, stageDir)
			logSetupEvent(ctx, "seclists (archive)", "URL: "+archiveURL, err)
			if err == nil {
				if revStamp != "" {
					revStamp = fmt.Sprintf("%s%s%d", revStamp, secListsURLSuffix, idx)
				}
				return revStamp, nil
			}
			lastErr = err
			_ = os.RemoveAll(stageDir)

			if errors.Is(err, errArchiveNotFound) || parentCtx.Err() != nil {
				break
			}
			if attempt < secListsArchiveRetries && !sleepWithContext(parentCtx, secListsRetryDelay) {
				return "", parentCtx.Err()
			}
		}
	}
	if lastErr == nil {
		return "", fmt.Errorf("no SecLists archive URLs configured")
	}
	return "", lastErr
}

func downloadAndExtractSecListsArchive(parentCtx context.Context, archiveURL, destDir string) (string, error) {
	resp, err := setupHTTPGetWithIdleTimeout(parentCtx, secListsTimeout, secListsIdleTimeout, archiveURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return "", fmt.Errorf("%w: %s", errArchiveNotFound, resp.Status)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("bad status code: %s", resp.Status)
	}

	gr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return "", fmt.Errorf("gzip reader failed: %w", err)
	}
	defer gr.Close()

	if err := extractTarStripTopDir(parentCtx, gr, destDir); err != nil {
		return "", fmt.Errorf("tar extraction failed: %w", err)
	}

	if !hasCompleteSecLists(destDir) {
		return "", fmt.Errorf("extracted archive missing required SecLists wordlists")
	}

	if etag := strings.TrimSpace(resp.Header.Get("ETag")); etag != "" {
		return "etag:" + etag, nil
	}
	if lm := strings.TrimSpace(resp.Header.Get("Last-Modified")); lm != "" {
		return "etag:" + lm, nil
	}
	return "", nil
}

func installSecListsGitClone(parentCtx context.Context, ctx *SetupContext, stageDir string) error {
	if _, err := exec.LookPath("git"); err != nil {
		return fmt.Errorf("git not found in PATH: %w", err)
	}

	var lastErr error
	for attempt := 1; attempt <= secListsCloneRetries; attempt++ {
		if err := parentCtx.Err(); err != nil {
			return err
		}
		_ = os.RemoveAll(stageDir)

		args := []string{
			"clone",
			"--depth", "1",
			"--single-branch",
			"-c", "http.version=HTTP/1.1",
			"-c", "http.lowSpeedLimit=1000",
			"-c", "http.lowSpeedTime=60",
			"-c", "pack.threads=1",
			"-c", "pack.windowMemory=100m",
			secListsRepoURL,
			stageDir,
		}
		err := runCommandInDirWithContext(parentCtx, ctx, secListsTimeout, "", "seclists (clone)", "git", args...)
		if err == nil && hasCompleteSecLists(stageDir) {
			return nil
		}
		if err == nil {
			err = fmt.Errorf("cloned repository missing required SecLists wordlists")
		}
		lastErr = err
		_ = os.RemoveAll(stageDir)

		if parentCtx.Err() != nil {
			return err
		}
		if attempt < secListsCloneRetries && !sleepWithContext(parentCtx, secListsRetryDelay) {
			return parentCtx.Err()
		}
	}
	return lastErr
}

func swapSecListsDir(stageDir, localPath string) error {
	backupPath := ""
	if _, statErr := os.Stat(localPath); statErr == nil {
		backupPath = fmt.Sprintf("%s.old-%d", localPath, time.Now().UnixNano())
		if err := os.Rename(localPath, backupPath); err != nil {
			return fmt.Errorf("failed to stage previous seclists directory: %w", err)
		}
	}
	if err := os.Rename(stageDir, localPath); err != nil {
		if backupPath != "" {
			_ = os.Rename(backupPath, localPath)
		}
		return fmt.Errorf("failed to finalize seclists directory: %w", err)
	}
	if backupPath != "" {
		_ = os.RemoveAll(backupPath)
	}
	return nil
}

func hasCompleteSecLists(basePath string) bool {
	if basePath == "" {
		return false
	}
	for _, rel := range secListsSentinelFiles {
		info, err := os.Stat(filepath.Join(basePath, rel))
		if err != nil || info.IsDir() || info.Size() == 0 {
			return false
		}
	}
	return true
}

func extractTarStripTopDir(ctx context.Context, r io.Reader, destDir string) error {
	tr := tar.NewReader(r)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := extractTarEntry(tr, hdr, destDir); err != nil {
			return err
		}
	}
}

func extractTarEntry(tr *tar.Reader, hdr *tar.Header, destDir string) error {
	switch hdr.Typeflag {
	case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
		return nil
	}

	relSlash, skip, err := stripTopArchiveDir(hdr.Name)
	if err != nil || skip {
		return err
	}
	target, err := safeArchiveTarget(destDir, relSlash)
	if err != nil {
		return err
	}

	switch hdr.Typeflag {
	case tar.TypeDir:
		return os.MkdirAll(target, 0755)
	case tar.TypeReg:
		return writeArchiveFile(target, hdr.Mode, tr)
	case tar.TypeSymlink:
		return writeArchiveSymlink(destDir, target, hdr.Linkname)
	case tar.TypeLink:
		return writeArchiveHardlink(destDir, target, hdr.Linkname)
	default:
		return nil
	}
}

func writeArchiveFile(target string, rawMode int64, r io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	mode := os.FileMode(rawMode)&0777 | 0600
	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func writeArchiveSymlink(destDir, target, linkname string) error {
	if linkname == "" || strings.ContainsRune(linkname, '\x00') {
		return fmt.Errorf("invalid symlink target %q", linkname)
	}
	linkSlashed := filepath.ToSlash(linkname)
	linkNative := filepath.FromSlash(linkname)
	if strings.HasPrefix(linkSlashed, "/") || filepath.IsAbs(linkNative) || filepath.VolumeName(linkNative) != "" {
		return fmt.Errorf("unsafe symlink target %q", linkname)
	}
	resolved := filepath.Clean(filepath.Join(filepath.Dir(target), linkNative))
	relCheck, err := filepath.Rel(destDir, resolved)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return fmt.Errorf("symlink target escapes destination: %q", linkname)
	}
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	_ = os.Remove(target)
	return os.Symlink(linkNative, target)
}

func writeArchiveHardlink(destDir, target, linkname string) error {
	relSlash, skip, err := stripTopArchiveDir(linkname)
	if err != nil {
		return err
	}
	if skip {
		return fmt.Errorf("invalid hardlink target %q", linkname)
	}
	linkTarget, err := safeArchiveTarget(destDir, relSlash)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	_ = os.Remove(target)
	return os.Link(linkTarget, target)
}

func stripTopArchiveDir(name string) (string, bool, error) {
	if strings.ContainsRune(name, '\x00') {
		return "", false, fmt.Errorf("unsafe archive path %q", name)
	}
	slashed := filepath.ToSlash(name)
	if strings.HasPrefix(slashed, "/") {
		return "", false, fmt.Errorf("unsafe absolute archive path %q", name)
	}
	clean := path.Clean(slashed)
	if clean == "." {
		return "", true, nil
	}
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", false, fmt.Errorf("unsafe archive path %q", name)
	}
	_, rest, hasSlash := strings.Cut(clean, "/")
	if !hasSlash || rest == "" {
		return "", true, nil
	}
	return rest, false, nil
}

func safeArchiveTarget(destDir, relSlash string) (string, error) {
	rel := filepath.FromSlash(relSlash)
	if filepath.IsAbs(rel) || filepath.VolumeName(rel) != "" {
		return "", fmt.Errorf("unsafe archive path %q", relSlash)
	}
	target := filepath.Join(destDir, rel)
	relCheck, err := filepath.Rel(destDir, target)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("archive path escapes destination: %q", relSlash)
	}
	return target, nil
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
