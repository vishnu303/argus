// Package setup orchestrates installation of all argus dependency tools.
package setup

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vishnu303/argus/pkg/progress"
	"github.com/vishnu303/argus/pkg/tools"
)

// RunConfig holds the configuration options passed from the CLI layer.
type RunConfig struct {
	Verbose        bool
	ForceUpdate    bool     // update outdated tools, templates, and wordlists
	ForceReinstall bool     // unconditionally rebuild/reinstall even if up to date
	Tools          []string // optional filter of tool or section names (empty = all)
	SkipSecLists   bool     // skip SecLists wordlist install/update
}

// SetupContext holds the configurations and resources for the current setup execution.
type SetupContext struct {
	Context      context.Context
	Config       RunConfig
	Logger       *SetupLogger
	InitialPATH  string // host PATH before setup prepends ~/.local/bin and ~/go/bin
	wantedFilter map[string]bool

	sectionTotal int // number of sections that will run, so headers print a correct [i/n]
	sectionDone  int // sections whose header has already been printed
}

// SectionHeader prints a section header with a computed [i/n] index. Under a --tool
// filter fewer sections run, so a hardcoded index would be wrong.
func (c *SetupContext) SectionHeader(title, detail string) {
	if c == nil {
		progress.Section(title, detail)
		return
	}
	c.sectionDone++
	total := c.sectionTotal
	if total <= 0 {
		total = c.sectionDone
	}
	progress.Section(fmt.Sprintf("[%d/%d] %s", c.sectionDone, total, title), detail)
}

// setupCtx returns c.Context if available, falling back to context.Background().
func setupCtx(c *SetupContext) context.Context {
	if c != nil && c.Context != nil {
		return c.Context
	}
	return context.Background()
}

// startSectionTracker creates a progress tracker and starts the spinner unless
// verbose output is enabled (which streams live tool output to stdout).
func startSectionTracker(c *SetupContext, total int) *progress.Tracker {
	tracker := progress.NewTracker(total)
	if c == nil || !c.IsVerbose() {
		tracker.RunSpinner()
	}
	return tracker
}

const defaultCommandTimeout = 10 * time.Minute

// IsVerbose returns true when verbose logging is enabled.
func (c *SetupContext) IsVerbose() bool {
	return c != nil && c.Config.Verbose
}

// IsForceUpdate returns true when outdated tools should be updated (or force-reinstalled).
func (c *SetupContext) IsForceUpdate() bool {
	return c != nil && (c.Config.ForceUpdate || c.Config.ForceReinstall)
}

// IsForceReinstall returns true when tools should be rebuilt even if versions match upstream.
func (c *SetupContext) IsForceReinstall() bool {
	return c != nil && c.Config.ForceReinstall
}

var sectionAliases = map[string]bool{
	"go":               true,
	"go_tools":         true,
	"python":           true,
	"python_tools":     true,
	"rust":             true,
	"x8":               true,
	"dns":              true,
	"massdns":          true,
	"seclists":         true,
	"wordlists":        true,
	"templates":        true,
	"nuclei-templates": true,
}

// ValidateToolFilter checks that every requested tool or section name is known.
func ValidateToolFilter(requested []string) error {
	if len(requested) == 0 {
		return nil
	}
	known := make(map[string]bool, len(sectionAliases)+32)
	for k := range sectionAliases {
		known[k] = true
	}
	for _, t := range tools.GetAllTools() {
		known[strings.ToLower(t.Name)] = true
	}
	var unknown []string
	for _, raw := range requested {
		for _, tok := range strings.Split(raw, ",") {
			name := strings.ToLower(strings.TrimSpace(tok))
			if name == "" {
				continue
			}
			if !known[name] {
				unknown = append(unknown, name)
			}
		}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return fmt.Errorf("unknown tool/section filter(s): %s", strings.Join(unknown, ", "))
	}
	return nil
}

func (c *SetupContext) ensureFilterMap() map[string]bool {
	if c == nil || len(c.Config.Tools) == 0 {
		return nil
	}
	if c.wantedFilter != nil {
		return c.wantedFilter
	}
	m := make(map[string]bool)
	for _, raw := range c.Config.Tools {
		for _, tok := range strings.Split(raw, ",") {
			if name := strings.ToLower(strings.TrimSpace(tok)); name != "" {
				m[name] = true
			}
		}
	}
	c.wantedFilter = m
	return m
}

func (c *SetupContext) hasToolFilter() bool {
	return len(c.ensureFilterMap()) > 0
}

// WantsAny returns true when no tool filter is active or any alias matches the active filter.
func (c *SetupContext) WantsAny(aliases ...string) bool {
	filter := c.ensureFilterMap()
	if len(filter) == 0 {
		return true
	}
	for _, a := range aliases {
		if filter[strings.ToLower(strings.TrimSpace(a))] {
			return true
		}
	}
	return false
}

func (c *SetupContext) needsGoRuntime() bool {
	if !c.hasToolFilter() {
		return true
	}
	if c.WantsAny("go", "go_tools", "massdns", "dns") {
		return true
	}
	for _, t := range tools.GoInstallableTools() {
		if c.WantsAny(t.Name) {
			return true
		}
	}
	return false
}

func (c *SetupContext) needsPrerequisites() bool {
	if !c.hasToolFilter() {
		return true
	}
	if c.needsGoRuntime() {
		return true
	}
	// enabledSections routes "templates" through the Go section, so it needs the
	// PATH setup that installPrerequisites performs even though it needs no Go toolchain.
	return c.WantsAny("python", "python_tools", "cloud_enum", "sublist3r", "rust", "x8", "templates", "nuclei-templates")
}

// RunCommand executes a command with the default timeout, streaming/logging via SetupLogger.
func (c *SetupContext) RunCommand(displayName string, name string, args ...string) error {
	return c.RunCommandInDirWithTimeout(defaultCommandTimeout, "", displayName, name, args...)
}

// RunCommandWithTimeout executes a command with the given timeout, streaming/logging via SetupLogger.
func (c *SetupContext) RunCommandWithTimeout(timeout time.Duration, displayName string, name string, args ...string) error {
	return c.RunCommandInDirWithTimeout(timeout, "", displayName, name, args...)
}

// RunCommandInDir executes a command in a specified directory with the default timeout, streaming/logging via SetupLogger.
func (c *SetupContext) RunCommandInDir(dir string, displayName string, name string, args ...string) error {
	return c.RunCommandInDirWithTimeout(defaultCommandTimeout, dir, displayName, name, args...)
}

// RunCommandInDirWithTimeout executes a command in a specified directory with the given timeout,
// ensuring the entire process group is terminated on cancellation or timeout.
func (c *SetupContext) RunCommandInDirWithTimeout(timeout time.Duration, dir string, displayName string, name string, args ...string) error {
	return runCommandInDirWithContext(setupCtx(c), c, timeout, dir, displayName, name, args...)
}

func runCommandInDirWithContext(parentCtx context.Context, c *SetupContext, timeout time.Duration, dir string, displayName string, name string, args ...string) error {
	if timeout <= 0 {
		timeout = defaultCommandTimeout
	}
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	setPGID(cmd) // Ensure process group is set so children are killed together
	cmd.Cancel = func() error {
		return killProcessGroup(cmd)
	}
	cmd.WaitDelay = 2 * time.Second

	if c != nil && c.Logger != nil {
		return c.Logger.CaptureCommandOutput(cmd, displayName, c.IsVerbose())
	}
	return cmd.Run()
}

// logSetupEvent records a non-exec setup operation (e.g. direct HTTP download) in SetupLogger.
func logSetupEvent(c *SetupContext, name, detail string, err error) {
	if c == nil || c.Logger == nil {
		return
	}
	c.Logger.Write("--- [%s] ---", name)
	if detail != "" {
		c.Logger.Write("%s", detail)
	}
	if err != nil {
		c.Logger.Write("ERROR: %v", err)
	} else {
		c.Logger.Write("STATUS: SUCCESS")
	}
	c.Logger.Write("")
}

// Run executes the complete argus setup workflow. Returns an error if any installer fails.
func Run(ctx context.Context, cfg RunConfig) error {
	if err := ValidateToolFilter(cfg.Tools); err != nil {
		return err
	}
	if cfg.ForceReinstall {
		cfg.ForceUpdate = true
	}

	start := time.Now()

	title := "Argus Setup"
	if cfg.ForceReinstall {
		title = "Argus Setup (force reinstall — rebuilding tools)"
	} else if cfg.ForceUpdate {
		title = "Argus Setup (update mode — updating outdated tools)"
	}
	progress.Header(title)

	logger, err := NewSetupLogger()
	if err == nil {
		defer logger.Close()
		progress.ItemInfo(fmt.Sprintf("Log file: %s", logger.Path()))
	}

	sctx := &SetupContext{
		Context:     ctx,
		Config:      cfg,
		Logger:      logger,
		InitialPATH: os.Getenv("PATH"),
	}

	sections := sctx.enabledSections()
	runPrereqs := sctx.needsPrerequisites()
	sctx.sectionTotal = len(sections)
	if runPrereqs {
		sctx.sectionTotal++
	}

	if runPrereqs {
		installPrerequisites(ctx, sctx)
	}

	ensureSystemGoOnPath()
	if sctx.needsGoRuntime() {
		if ok, _ := checkGoVersion(); !ok {
			progress.ItemFail("Go runtime validation failed", fmt.Sprintf("Please install Go 1.%d+ manually", minGoVersion))
			return fmt.Errorf("Go runtime validation failed: Go version >= 1.%d is required", minGoVersion)
		}
	}

	var totalInstalled, totalSkipped, totalFailed int32
	for _, sec := range sections {
		if sctx.Context != nil && sctx.Context.Err() != nil {
			break
		}
		i, s, f := sec(sctx)
		totalInstalled += int32(i)
		totalSkipped += int32(s)
		totalFailed += int32(f)
	}

	if sctx.IsForceUpdate() {
		warnShadowedBinaries(sctx)
	}

	if sctx.Logger != nil {
		sctx.Logger.Write("=== Setup Complete ===")
		sctx.Logger.Write("Duration: %s", time.Since(start).Round(time.Second))
		sctx.Logger.Write("Installed/Updated: %d, Up-to-date/Skipped: %d, Failed: %d", totalInstalled, totalSkipped, totalFailed)
	}

	if sctx.IsForceUpdate() {
		progress.UpdateSummary(totalInstalled, totalSkipped, totalFailed, time.Since(start))
	} else {
		progress.Summary(totalInstalled, totalSkipped, totalFailed, time.Since(start))
	}
	progress.Tip("Ensure $GOPATH/bin is in your $PATH")

	if totalFailed > 0 && logger != nil {
		progress.Tip(fmt.Sprintf("Check log for errors: %s", logger.Path()))
	}

	if totalFailed > 0 {
		return fmt.Errorf("setup completed with %d failures", totalFailed)
	}
	return nil
}

func (c *SetupContext) enabledSections() []func(*SetupContext) (int, int, int) {
	var sections []func(*SetupContext) (int, int, int)
	goAliases := []string{"go", "go_tools", "templates", "nuclei-templates"}
	for _, t := range tools.GoInstallableTools() {
		goAliases = append(goAliases, t.Name)
	}
	if c.WantsAny(goAliases...) {
		sections = append(sections, installGoToolsSection)
	}
	if c.WantsAny("python", "python_tools", "cloud_enum", "sublist3r") {
		sections = append(sections, installPythonToolsSection)
	}
	if c.WantsAny("rust", "x8") {
		sections = append(sections, installX8Section)
	}
	if c.WantsAny("dns", "massdns") {
		sections = append(sections, installMassDNSSection)
	}
	if !c.Config.SkipSecLists && c.WantsAny("seclists", "wordlists") {
		sections = append(sections, installSecListsSection)
	}
	return sections
}

// removeOrphanedDirs deletes leftover staging/backup directories under parent that match
// the given glob patterns, returning how many were removed. A nil guard means the pattern is
// always safe to reclaim; otherwise guard must confirm the live installation is intact. A kill
// between the two renames of an atomic swap can leave the only working copy inside a backup
// directory, so those are never deleted unconditionally.
func removeOrphanedDirs(parent string, patterns []string, guard func() bool) int {
	if guard != nil && !guard() {
		return 0
	}
	removed := 0
	for _, pattern := range patterns {
		matches, err := filepath.Glob(filepath.Join(parent, pattern))
		if err != nil {
			continue
		}
		for _, m := range matches {
			if info, statErr := os.Stat(m); statErr != nil || !info.IsDir() {
				continue
			}
			if os.RemoveAll(m) == nil {
				removed++
			}
		}
	}
	return removed
}

// resolveGOPATH returns the resolved GOPATH directory path, or an error if the user home directory cannot be found.
func resolveGOPATH() (string, error) {
	gopath := os.Getenv("GOPATH")
	if gopath == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("failed to get user home directory: %w", err)
		}
		gopath = filepath.Join(home, "go")
	}
	return gopath, nil
}
