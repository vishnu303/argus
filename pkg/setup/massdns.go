// Package setup orchestrates installation of all argus dependency tools.
package setup

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/progress"
)

var massdnsRepoURL = "https://github.com/blechschmidt/massdns.git"

// installMassDNSSection clones, compiles, and atomically installs MassDNS from source.
func installMassDNSSection(ctx *SetupContext) (installed, skipped, failed int) {
	ctx.SectionHeader("DNS Engines (MassDNS)", "")

	_, binFound := exec.LookPath("massdns")
	if !ctx.IsForceUpdate() && binFound == nil {
		progress.ItemOK("Already installed")
		return 0, 1, 0
	}

	remoteSHA := ""
	if ctx.IsForceUpdate() && !ctx.IsForceReinstall() && binFound == nil {
		if readToolRevStamp("massdns") == "" {
			// No stamp means this binary came from the system package manager, so there is
			// nothing to compare against and it will be rebuilt from source every --update.
			progress.ItemInfo("massdns was not built by argus — rebuilding from source to bring it under argus management")
		}
		if sha := resolveRemoteGitHEAD(setupCtx(ctx), massdnsRepoURL); sha != "" {
			remoteSHA = sha
			if cur := readToolRevStamp("massdns"); cur != "" && cur == remoteSHA {
				progress.ItemOK(fmt.Sprintf("massdns (%s — up-to-date)", shortRev(remoteSHA)))
				return 0, 1, 0
			}
		}
	}

	if runtime.GOOS == "windows" {
		progress.ItemInfo("Windows requires manual install from github.com/blechschmidt/massdns")
		return 0, 0, 0
	}

	tracker := startSectionTracker(ctx, 3)

	goPath, err := resolveGOPATH()
	if err != nil {
		tracker.StopSpinner()
		progress.ItemFail("massdns", "failed to resolve GOPATH: "+err.Error())
		return 0, 0, 1
	}
	binDir := filepath.Join(goPath, "bin")

	tempDir, err := os.MkdirTemp("", "massdns_*")
	if err != nil {
		tracker.StopSpinner()
		progress.ItemFail("massdns", "failed to create temp directory")
		return 0, 0, 1
	}
	defer os.RemoveAll(tempDir)

	tracker.Start("clone")
	if cloneErr := ctx.RunCommand("massdns (clone)", "git", "clone", "--depth", "1", massdnsRepoURL, tempDir); cloneErr != nil {
		tracker.Fail("clone", cloneErr.Error())
		tracker.StopSpinner()
		return 0, 0, 1
	}
	tracker.Complete("clone")

	tracker.Start("compile")
	if compileErr := ctx.RunCommandInDir(tempDir, "massdns (compile)", "make", "-j", fmt.Sprintf("%d", runtime.NumCPU())); compileErr != nil {
		tracker.Fail("compile", compileErr.Error())
		tracker.StopSpinner()
		return 0, 0, 1
	}
	tracker.Complete("compile")

	tracker.Start("install")
	if err := atomicCopyExecutable(filepath.Join(tempDir, "bin", "massdns"), filepath.Join(binDir, "massdns")); err != nil {
		tracker.Fail("install", err.Error())
		tracker.StopSpinner()
		return 0, 0, 1
	}
	if builtSHA := readLocalGitHEAD(tempDir); builtSHA != "" {
		writeToolRevStamp("massdns", builtSHA)
	} else if remoteSHA != "" {
		writeToolRevStamp("massdns", remoteSHA)
	}
	tracker.Complete("install")
	tracker.StopSpinner()

	return 1, 0, 0
}

func atomicCopyExecutable(src, dst string) error {
	binDir := filepath.Dir(dst)
	if err := os.MkdirAll(binDir, 0755); err != nil {
		return err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(binDir, "."+filepath.Base(dst)+".tmp.*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0755); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func resolveRemoteGitHEAD(ctx context.Context, repoURL string) string {
	if repoURL == "" {
		return ""
	}
	if _, err := exec.LookPath("git"); err != nil {
		return ""
	}
	lsCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(lsCtx, "git", "ls-remote", repoURL, "HEAD")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return ""
	}
	fields := strings.Fields(out.String())
	if len(fields) == 0 {
		return ""
	}
	return strings.TrimSpace(fields[0])
}

func readLocalGitHEAD(repoDir string) string {
	if repoDir == "" {
		return ""
	}
	gitDir := filepath.Join(repoDir, ".git")
	headBytes, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return ""
	}
	head := strings.TrimSpace(string(headBytes))
	if !strings.HasPrefix(head, "ref:") {
		return head
	}
	ref := strings.TrimSpace(strings.TrimPrefix(head, "ref:"))
	if refBytes, err := os.ReadFile(filepath.Join(gitDir, filepath.FromSlash(ref))); err == nil {
		return strings.TrimSpace(string(refBytes))
	}
	if packedBytes, err := os.ReadFile(filepath.Join(gitDir, "packed-refs")); err == nil {
		for _, line := range strings.Split(string(packedBytes), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[1] == ref {
				return fields[0]
			}
		}
	}
	return ""
}

func toolRevStampPath(tool string) string {
	return filepath.Join(paths.ArgusHome(), "cache", "setup_revs", tool)
}

func readToolRevStamp(tool string) string {
	data, err := os.ReadFile(toolRevStampPath(tool))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func writeToolRevStamp(tool, rev string) {
	rev = strings.TrimSpace(rev)
	if rev == "" {
		return
	}
	p := toolRevStampPath(tool)
	if os.MkdirAll(filepath.Dir(p), 0755) != nil {
		return
	}
	_ = os.WriteFile(p, []byte(rev+"\n"), 0644)
}

func shortRev(rev string) string {
	if len(rev) > 8 {
		return rev[:8]
	}
	return rev
}
