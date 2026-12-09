// Package setup orchestrates installation of all argus dependency tools.
package setup

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/vishnu303/argus/pkg/progress"
)

// moduleRegex validates Python module identifiers to prevent command injection or malformed paths.
var moduleRegex = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// pipPythonRe extracts the interpreter version from `pip --version` output, e.g.
// "pip 24.0 from /usr/lib/python3/dist-packages/pip (python 3.11)".
var pipPythonRe = regexp.MustCompile(`\(python (\d+\.\d+)`)

// resolvePythonForPip returns the interpreter the resolved pip actually belongs to.
// resolvePip may return `pip` while `python3` points at a different interpreter; hardcoding
// python3 for the import check and the shim then marks a successful install as failed.
func resolvePythonForPip(ctx *SetupContext, pip string) string {
	if pip == "" {
		return "python3"
	}
	vCtx, cancel := context.WithTimeout(setupCtx(ctx), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(vCtx, pip, "--version").CombinedOutput()
	if err != nil {
		return "python3"
	}
	m := pipPythonRe.FindSubmatch(out)
	if len(m) != 2 {
		return "python3"
	}
	candidate := "python" + string(m[1])
	if _, lookErr := exec.LookPath(candidate); lookErr != nil {
		return "python3"
	}
	return candidate
}

func isValidPythonModule(module string) bool {
	return moduleRegex.MatchString(module)
}

// pyTools defines the Python-based security tools installed via pip.
var pyTools = []struct {
	name    string
	pkg     string
	cmdName string
	module  string
}{
	{"cloud_enum", "git+https://github.com/initstring/cloud_enum.git", "cloud_enum.py", "cloud_enum"},
	{"sublist3r", "sublist3r", "sublist3r", "sublist3r"},
}

// sublist3rPinArgs specifies the pip arguments used to pin urllib3 and requests for sublist3r compatibility.
var sublist3rPinArgs = []string{"install", "--break-system-packages", "requests", "urllib3<2"}

// installPythonToolsSection checks and installs Python-based tools sequentially.
func installPythonToolsSection(ctx *SetupContext) (int, int, int) {
	pip := resolvePip()
	if pip == "" {
		ctx.SectionHeader("Python Tools", "")
		progress.ItemInfo("pip not found — skipping")
		return 0, 0, 0
	}
	interp := resolvePythonForPip(ctx, pip)

	type pyTool struct{ name, pkg, cmd, module string }
	var toInstall []pyTool
	skippedCount := 0
	invalidCount := 0
	for _, t := range pyTools {
		if ctx != nil && !ctx.WantsAny(t.name, "python", "python_tools") {
			continue
		}
		if !isValidPythonModule(t.module) {
			progress.ItemFail(t.name, fmt.Sprintf("invalid module identifier: %s", t.module))
			invalidCount++
			continue
		}
		if !ctx.IsForceUpdate() && pythonToolInstalled(interp, t.name, t.cmdName, t.module) {
			_ = ensurePythonToolShim(interp, t.name, t.module)
			skippedCount++
			continue
		}
		toInstall = append(toInstall, pyTool{t.name, t.pkg, t.cmdName, t.module})
	}

	totalToInstall := len(toInstall)
	verb := "to install"
	if ctx.IsForceUpdate() {
		verb = "to update"
	}
	detail := fmt.Sprintf("%d %s, %d already installed", totalToInstall, verb, skippedCount)
	if skippedCount == 0 {
		detail = fmt.Sprintf("%d %s", totalToInstall, verb)
	}
	ctx.SectionHeader("Python Tools", detail)

	if totalToInstall == 0 {
		if invalidCount == 0 {
			progress.ItemInfo("Nothing to do")
		}
		return 0, skippedCount, invalidCount
	}

	tracker := startSectionTracker(ctx, totalToInstall)
	breakSysPkgs := pipSupportsBreakSystemPackages(ctx, pip)
	upgrade := ctx.IsForceUpdate()

	for _, t := range toInstall {
		tracker.Start(t.name)
		args := pipInstallArgs(breakSysPkgs, upgrade, strings.HasPrefix(t.pkg, "git+"), t.pkg)
		err := ctx.RunCommand(t.name, pip, args...)
		if err != nil {
			tracker.Fail(t.name, err.Error())
			continue
		}

		// sublist3r depends on requests/urllib3, but urllib3 v2.x dropped
		// urllib3.packages.six.moves, which it relies on.
		// Force urllib3<2 to guarantee the working 1.26.x series is on disk.
		if t.name == "sublist3r" {
			pinArgs := sublist3rPinArgs
			if !breakSysPkgs {
				pinArgs = pipInstallArgs(false, false, false, "requests", "urllib3<2")
			}
			pinErr := ctx.RunCommand(t.name+" (urllib3/requests pin)", pip, pinArgs...)
			if pinErr != nil {
				tracker.Fail(t.name, "pin requests/urllib3 failed: "+pinErr.Error())
				continue
			}
		}

		if err := ensurePythonToolShim(interp, t.name, t.module); err != nil {
			tracker.Fail(t.name, err.Error())
		} else {
			tracker.Complete(t.name)
		}
	}

	tracker.StopSpinner()

	i, _, f := tracker.Stats()
	return i, skippedCount, f
}

// pipSupportsBreakSystemPackages probes whether the resolved pip binary
// supports PEP 668's --break-system-packages flag (pip >= 23.0.1).
func pipSupportsBreakSystemPackages(ctx *SetupContext, pip string) bool {
	out, _ := exec.CommandContext(setupCtx(ctx), pip, "install", "--help").CombinedOutput()
	return strings.Contains(string(out), "--break-system-packages")
}

// pipInstallArgs constructs arguments for `pip install`, adding
// --break-system-packages and --upgrade / --no-cache-dir when requested.
func pipInstallArgs(breakSysPkgs, upgrade, noCache bool, pkgs ...string) []string {
	args := make([]string, 0, len(pkgs)+5)
	args = append(args, "install")
	if breakSysPkgs {
		args = append(args, "--break-system-packages")
	}
	if upgrade {
		args = append(args, "--upgrade")
	}
	if noCache {
		args = append(args, "--no-cache-dir")
	}
	return append(args, pkgs...)
}

// resolvePip returns the first available pip binary name, or "" if none found.
func resolvePip() string {
	for _, name := range []string{"pip3", "pip"} {
		if _, err := exec.LookPath(name); err == nil {
			return name
		}
	}
	return ""
}

// pythonToolInstalled checks if a tool or Python module is already installed on the system.
func pythonToolInstalled(interp, name, cmdName, module string) bool {
	if _, err := exec.LookPath(name); err == nil {
		return true
	}
	if cmdName != "" {
		if _, err := exec.LookPath(cmdName); err == nil {
			return true
		}
	}
	if module != "" && isValidPythonModule(module) && pythonModuleInstalled(interp, module) {
		return true
	}
	return false
}

// pythonModuleInstalled checks if a python module is importable by the given interpreter.
func pythonModuleInstalled(interp, module string) bool {
	if module == "" || !isValidPythonModule(module) {
		return false
	}
	return exec.Command(interp, "-c", "import "+module).Run() == nil
}

// ensurePythonToolShim ensures a wrapper bash script is created in ~/.local/bin to invoke python modules easily.
func ensurePythonToolShim(interp, name, module string) error {
	if name == "" || module == "" {
		return nil
	}
	if !isValidPythonModule(module) {
		return fmt.Errorf("invalid module identifier: %s", module)
	}
	if _, err := exec.LookPath(name); err == nil {
		return nil
	}
	if !pythonModuleInstalled(interp, module) {
		return fmt.Errorf("%s module is not importable after install", module)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		return err
	}

	shimPath := filepath.Join(binDir, name)
	shim := fmt.Sprintf("#!/usr/bin/env bash\n%s -m %s \"$@\"\n", interp, module)
	return os.WriteFile(shimPath, []byte(shim), 0755)
}
