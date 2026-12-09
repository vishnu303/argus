// Package setup orchestrates installation of all argus dependency tools.
package setup

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/vishnu303/argus/pkg/progress"
	"github.com/vishnu303/argus/pkg/tools"
)

// distroFamily identifies the Linux distribution family for package management.
type distroFamily int

const (
	distroUnknown distroFamily = iota
	distroDebian               // Debian, Ubuntu, Kali, etc.
	distroArch                 // Arch, CachyOS, Manjaro, EndeavourOS, etc.
)

// detectDistro reads /etc/os-release and returns the distro family.
// Falls back to distroUnknown if the file is missing or unrecognised.
func detectDistro() distroFamily {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return distroUnknown
	}
	defer f.Close()

	var id, idLike string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "ID=") {
			id = strings.Trim(strings.TrimPrefix(line, "ID="), "\"")
		} else if strings.HasPrefix(line, "ID_LIKE=") {
			idLike = strings.Trim(strings.TrimPrefix(line, "ID_LIKE="), "\"")
		}
	}

	// Check ID first, then ID_LIKE for derivatives
	combined := id + " " + idLike
	switch {
	case containsWord(combined, "arch"):
		return distroArch
	case containsWord(combined, "debian") || containsWord(combined, "ubuntu"):
		return distroDebian
	}
	return distroUnknown
}

// containsWord checks if any whitespace-separated token in s equals word.
func containsWord(s, word string) bool {
	for _, w := range strings.Fields(s) {
		if w == word {
			return true
		}
	}
	return false
}

// installPrerequisites checks and installs system-level packages.
func installPrerequisites(goCtx context.Context, ctx *SetupContext) {
	ctx.SectionHeader("Prerequisites", "")

	if runtime.GOOS != "linux" {
		progress.ItemInfo("Auto-install only supported on Linux (Debian/Ubuntu, Arch/CachyOS).")
		progress.ItemInfo("Please ensure: go, pip3, git, make, gcc, libpcap")
		// Still export ~/.local/bin and ~/go/bin: later sections install x8 and the
		// Python shims into ~/.local/bin and must be visible to LookPath in this run.
		ensurePathSetup()
		return
	}

	// Ensure Go runtime is installed and at least 1.26
	if _, err := ensureGoInstalledWithCtx(goCtx, ctx); err != nil {
		progress.ItemFail("Go setup failed", err.Error())
		return
	}

	distro := detectDistro()
	if distro == distroUnknown {
		progress.ItemInfo("Unrecognised Linux distribution — cannot auto-install other prerequisites.")
		progress.ItemInfo("Please ensure: pip3, gem, git, make, gcc, libpcap")
		ensurePathSetup()
		return
	}

	type prereq struct {
		name       string
		binary     string
		aptPkg     string // Debian/Ubuntu
		pacmanPkg  string // Arch/CachyOS
		dpkgPkg    string // dpkg -l check on Debian
		pacmanQPkg string // pacman -Qi check on Arch
	}

	prereqs := []prereq{
		{"pip3", "pip3", "python3-pip", "python-pip", "", ""},
		{"Cargo", "cargo", "cargo", "rust", "", ""},
		{"pkg-config", "pkg-config", "pkg-config", "pkgconf", "", ""},
		{"libssl-dev", "", "libssl-dev", "openssl", "libssl-dev", "openssl"},
		{"Git", "git", "git", "git", "", ""},
		{"Make", "make", "make", "make", "", ""},
		{"GCC", "gcc", "gcc", "gcc", "", ""},
		{"libpcap", "", "libpcap-dev", "libpcap", "libpcap-dev", "libpcap"},
	}

	var toInstall []string
	for _, p := range prereqs {
		if isPrereqInstalled(p.binary, p.dpkgPkg, p.pacmanQPkg, distro) {
			progress.ItemOK(p.name)
		} else {
			progress.ItemPending(p.name)
			switch distro {
			case distroDebian:
				toInstall = append(toInstall, p.aptPkg)
			case distroArch:
				toInstall = append(toInstall, p.pacmanPkg)
			}
		}
	}

	if len(toInstall) == 0 {
		progress.ItemInfo("All prerequisites ready")
		ensurePathSetup()
		return
	}

	switch distro {
	case distroDebian:
		progress.ItemInfo(fmt.Sprintf("Installing %d packages via apt...", len(toInstall)))
		_ = runSysCmd(goCtx, ctx, "sudo", "apt", "update", "-qq")
		if err := runSysCmd(goCtx, ctx, "sudo", append([]string{"apt", "install", "-y", "-qq"}, toInstall...)...); err != nil {
			progress.ItemFail("apt install", err.Error())
		} else {
			progress.ItemOK(fmt.Sprintf("%d packages installed", len(toInstall)))
		}
	case distroArch:
		progress.ItemInfo(fmt.Sprintf("Installing %d packages via pacman...", len(toInstall)))
		if err := runSysCmd(goCtx, ctx, "sudo", append([]string{"pacman", "-S", "--noconfirm", "--needed"}, toInstall...)...); err != nil {
			progress.ItemFail("pacman install", err.Error())
		} else {
			progress.ItemOK(fmt.Sprintf("%d packages installed", len(toInstall)))
		}
	}

	ensurePathSetup()
}

// isPrereqInstalled check binary presence or package-manager install status.
func isPrereqInstalled(binary, dpkgPkg, pacmanQPkg string, distro distroFamily) bool {
	// Prefer binary check — works on all distros
	if binary != "" {
		_, err := exec.LookPath(binary)
		return err == nil
	}
	// Fall back to package-manager query for header-only packages
	switch distro {
	case distroDebian:
		if dpkgPkg != "" {
			return dpkgPackageInstalled(dpkgPkg)
		}
	case distroArch:
		if pacmanQPkg != "" {
			return exec.Command("pacman", "-Qi", pacmanQPkg).Run() == nil
		}
	}
	return false
}

// dpkgPackageInstalled reports whether a package is fully installed. A bare
// `dpkg -l` exit-code check is not enough: it succeeds for rc-state packages
// (removed, config-files remain), which would hide a missing libssl-dev/libpcap-dev.
func dpkgPackageInstalled(pkg string) bool {
	out, err := exec.Command("dpkg", "-s", pkg).Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, "Status:"); ok {
			return isDpkgStatusInstalled(rest)
		}
	}
	return false
}

// isDpkgStatusInstalled reports whether the value of a dpkg "Status:" field
// (e.g. "install ok installed") describes a fully installed package.
func isDpkgStatusInstalled(status string) bool {
	fields := strings.Fields(status)
	return len(fields) > 0 && fields[len(fields)-1] == "installed"
}

// runSysCmd runs a system command, redirecting to SetupLogger and terminal live.
// It mirrors runCommandInDirWithContext by taking the parent context explicitly.
func runSysCmd(parentCtx context.Context, ctx *SetupContext, name string, args ...string) error {
	if ctx.Logger != nil {
		ctx.Logger.Write("Running system command: %s %s", name, strings.Join(args, " "))
	}
	// Deliberately no deadline: sudo blocks interactively on the password prompt and a
	// timeout would kill it. Cancellation via the parent context must still work.
	cmd := exec.CommandContext(parentCtx, name, args...)
	cmd.Stdin = os.Stdin

	var stdout, stderr bytes.Buffer
	if ctx.IsVerbose() {
		cmd.Stdout = io.MultiWriter(os.Stdout, &stdout)
		cmd.Stderr = io.MultiWriter(os.Stderr, &stderr)
	} else {
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
	}

	setPGID(cmd) // Ensure process group is set so children are killed together
	cmd.Cancel = func() error {
		return killProcessGroup(cmd)
	}
	cmd.WaitDelay = 2 * time.Second

	err := cmd.Run()
	if ctx.Logger != nil {
		ctx.Logger.Write("--- [system_cmd: %s] ---", name)
		ctx.Logger.Write("Command: %s", cmd.String())
		if stdout.Len() > 0 {
			ctx.Logger.Write("STDOUT:\n%s", stdout.String())
		}
		if stderr.Len() > 0 {
			ctx.Logger.Write("STDERR:\n%s", stderr.String())
		}
		if err != nil {
			ctx.Logger.Write("System command failed: %v", err)
		} else {
			ctx.Logger.Write("System command completed successfully")
		}
		ctx.Logger.Write("")
	}
	return err
}

// ensurePathSetup adds ~/.local/bin and ~/go/bin to PATH in shell configuration files.
func ensurePathSetup() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}

	// POSIX shell exports (bash, zsh)
	pathsToAdd := []string{
		`export PATH="$HOME/.local/bin:$PATH"`,
		`export PATH="$HOME/go/bin:$PATH"`,
	}

	rcFiles := []string{
		filepath.Join(home, ".bashrc"),
		filepath.Join(home, ".zshrc"),
	}

	comment := "# Argus PATH configuration"

	for _, rc := range rcFiles {
		if _, err := os.Stat(rc); os.IsNotExist(err) {
			continue // skip if the user doesn't use this shell
		}

		if added, err := appendLinesToFile(rc, pathsToAdd, comment); err == nil && added {
			progress.ItemOK(fmt.Sprintf("Added paths to %s (Restart terminal to apply)", filepath.Base(rc)))
		}
	}

	// Fish shell support (CachyOS default)
	fishConfig := filepath.Join(home, ".config", "fish", "config.fish")
	if _, err := os.Stat(fishConfig); err == nil {
		fishPaths := []string{
			`fish_add_path -g $HOME/.local/bin`,
			`fish_add_path -g $HOME/go/bin`,
		}
		if added, err := appendLinesToFile(fishConfig, fishPaths, comment); err == nil && added {
			progress.ItemOK("Added paths to config.fish (Restart terminal to apply)")
		}
	}

	// Update the current Go process's PATH so that subsequent setup functions
	// or tool runs in this same execution session can find the new paths instantly.
	currentPath := os.Getenv("PATH")
	localBin := filepath.Join(home, ".local", "bin")
	goBin := filepath.Join(home, "go", "bin")

	if !pathListContains(currentPath, localBin) {
		currentPath = localBin + string(os.PathListSeparator) + currentPath
	}
	if !pathListContains(currentPath, goBin) {
		currentPath = goBin + string(os.PathListSeparator) + currentPath
	}
	_ = os.Setenv("PATH", currentPath)
}

// appendLinesToFile checks if lines exist in the file, and appends them with a preceding comment if any are missing.
func appendLinesToFile(filePath string, lines []string, comment string) (bool, error) {
	content, err := os.ReadFile(filePath)
	if err != nil {
		return false, err
	}

	fileContent := string(content)
	// Match whole, uncommented lines. A substring check let a user's commented-out
	// `# export PATH="$HOME/.local/bin:$PATH"` suppress the real append forever.
	present := make(map[string]bool)
	for _, existing := range strings.Split(fileContent, "\n") {
		trimmed := strings.TrimSpace(existing)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		present[trimmed] = true
	}

	var toAdd []string
	for _, line := range lines {
		if !present[strings.TrimSpace(line)] {
			toAdd = append(toAdd, line)
		}
	}

	if len(toAdd) == 0 {
		return false, nil
	}

	f, err := os.OpenFile(filePath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return false, err
	}
	defer f.Close()

	if _, err := f.WriteString("\n" + comment + "\n"); err != nil {
		return false, err
	}
	for _, line := range toAdd {
		if _, err := f.WriteString(line + "\n"); err != nil {
			return false, err
		}
	}

	return true, nil
}

// warnShadowedBinaries warns when an earlier directory in InitialPATH contains an executable
// that shadows an Argus-managed binary in $GOPATH/bin or ~/.local/bin.
func warnShadowedBinaries(ctx *SetupContext) {
	if ctx == nil || ctx.InitialPATH == "" {
		return
	}
	candidates := managedBinaryPaths()
	if len(candidates) == 0 {
		return
	}
	pathDirs := filepath.SplitList(ctx.InitialPATH)
	for _, name := range slices.Sorted(maps.Keys(candidates)) {
		managedPath := candidates[name]
		if _, sErr := os.Stat(managedPath); sErr != nil {
			continue
		}
		if alt := findShadowingBinary(name, managedPath, pathDirs); alt != "" {
			msg := fmt.Sprintf("Warning: %s resolves to %s before %s — update PATH order to use newly updated binary", name, alt, managedPath)
			progress.ItemInfo(msg)
			logSetupEvent(ctx, "path-shadow", msg, nil)
		}
	}
}

func managedBinaryPaths() map[string]string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	goBinDir := filepath.Join(home, "go", "bin")
	if gp, gpErr := resolveGOPATH(); gpErr == nil && gp != "" {
		goBinDir = filepath.Join(gp, "bin")
	}
	localBinDir := filepath.Join(home, ".local", "bin")

	candidates := make(map[string]string)
	for _, t := range tools.GoInstallableTools() {
		candidates[t.Name] = filepath.Join(goBinDir, t.Name)
	}
	candidates["massdns"] = filepath.Join(goBinDir, "massdns")
	candidates["x8"] = filepath.Join(localBinDir, "x8")
	candidates["sublist3r"] = filepath.Join(localBinDir, "sublist3r")
	candidates["cloud_enum"] = filepath.Join(localBinDir, "cloud_enum")
	return candidates
}

func findShadowingBinary(name, managedPath string, pathDirs []string) string {
	managedClean := filepath.Clean(filepath.Dir(managedPath))
	for _, dir := range pathDirs {
		if filepath.Clean(dir) == managedClean {
			return ""
		}
		alt := filepath.Join(dir, name)
		if info, err := os.Stat(alt); err == nil && !info.IsDir() {
			return alt
		}
	}
	return ""
}
