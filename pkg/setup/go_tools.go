// Package setup orchestrates installation of all argus dependency tools.
package setup

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/vishnu303/argus/pkg/progress"
	"github.com/vishnu303/argus/pkg/tools"
)

const maxConcurrentGoInstalls = 2

type goToolInstall struct {
	name    string
	url     string
	prevVer string
	nextVer string
}

// installGoToolsSection checks and installs/updates Go-based tools with bounded concurrency
// and version-aware skipping in update mode (unless --force is set).
func installGoToolsSection(ctx *SetupContext) (int, int, int) {
	toInstall, upToDateItems, skippedCount := planGoToolActions(ctx)
	printGoSectionHeader(ctx, len(toInstall), skippedCount, upToDateItems)

	if len(toInstall) == 0 {
		progress.ItemInfo("Nothing to do")
		tmplsFailed := runTemplatesIfWanted(ctx)
		return 0, skippedCount, tmplsFailed
	}

	tracker := startSectionTracker(ctx, len(toInstall))
	runGoToolWorkerPool(ctx, tracker, toInstall)
	tracker.StopSpinner()

	tmplsFailed := runTemplatesIfWanted(ctx)
	i, _, f := tracker.Stats()
	return i, skippedCount, f + tmplsFailed
}

func runTemplatesIfWanted(ctx *SetupContext) int {
	if setupCtx(ctx).Err() != nil {
		return 0
	}
	if ctx != nil && !ctx.WantsAny("go", "go_tools", "nuclei", "templates", "nuclei-templates") {
		return 0
	}
	ok := maybeUpdateNucleiTemplates(ctx)
	if !ok && ctx != nil && ctx.hasToolFilter() && ctx.WantsAny("templates", "nuclei-templates") && !ctx.WantsAny("nuclei", "go", "go_tools") {
		return 1
	}
	return 0
}

func printGoSectionHeader(ctx *SetupContext, installCount, skippedCount int, upToDate []string) {
	label := "already installed"
	verb := "to install"
	if ctx.IsForceUpdate() {
		label = "up-to-date"
		verb = "to update"
	}
	detail := fmt.Sprintf("%d %s, %d %s", installCount, verb, skippedCount, label)
	if skippedCount == 0 {
		detail = fmt.Sprintf("%d %s", installCount, verb)
	}
	progress.Section("[2/6] Go Tools", detail)
	for _, msg := range upToDate {
		progress.ItemOK(msg)
	}
}

func planGoToolActions(ctx *SetupContext) (toInstall []goToolInstall, upToDate []string, skippedCount int) {
	var candidates []tools.ToolInfo
	for _, t := range tools.GoInstallableTools() {
		if ctx != nil && !ctx.WantsAny(t.Name, "go", "go_tools") {
			continue
		}
		if !ctx.IsForceUpdate() {
			if found, _ := t.CheckStatus(); found {
				skippedCount++
				continue
			}
			toInstall = append(toInstall, goToolInstall{name: t.Name, url: t.InstallURL})
			continue
		}
		candidates = append(candidates, t)
	}
	if len(candidates) == 0 {
		return toInstall, upToDate, skippedCount
	}

	localInfo := collectLocalGoToolInfo(candidates)
	var latestVersions map[string]string
	if ctx != nil && !ctx.IsForceReinstall() {
		latestVersions = resolveLatestVersionsForCandidates(ctx, candidates, localInfo)
	}

	for _, t := range candidates {
		loc := localInfo[t.Name]
		latestVer := latestVersions[loc.modPath]
		if ctx != nil && !ctx.IsForceReinstall() && loc.canSkipUpdate(latestVer) {
			upToDate = append(upToDate, fmt.Sprintf("%s (%s — up-to-date)", t.Name, loc.version))
			logSetupEvent(ctx, t.Name, fmt.Sprintf("Installed %s == latest %s (skipped)", loc.version, latestVer), nil)
			skippedCount++
			continue
		}
		toInstall = append(toInstall, goToolInstall{
			name:    t.Name,
			url:     t.InstallURL,
			prevVer: loc.version,
			nextVer: latestVer,
		})
	}
	return toInstall, upToDate, skippedCount
}

type localGoBinaryInfo struct {
	binPath string
	modPath string
	version string
	matches bool
}

func (l localGoBinaryInfo) canSkipUpdate(latestVer string) bool {
	return l.matches && l.version != "" && l.version != "(devel)" && latestVer != "" && l.version == latestVer
}

func collectLocalGoToolInfo(candidates []tools.ToolInfo) map[string]localGoBinaryInfo {
	out := make(map[string]localGoBinaryInfo, len(candidates))
	goBinDir := ""
	if gp, err := resolveGOPATH(); err == nil && gp != "" {
		goBinDir = filepath.Join(gp, "bin")
	}
	exeSuffix := ""
	if runtime.GOOS == "windows" {
		exeSuffix = ".exe"
	}
	for _, t := range candidates {
		binPath := ""
		if goBinDir != "" {
			candidate := filepath.Join(goBinDir, t.Name+exeSuffix)
			if st, err := os.Stat(candidate); err == nil && !st.IsDir() && st.Size() > 0 {
				binPath = candidate
			}
		}
		if binPath == "" {
			continue
		}
		bi, err := buildinfo.ReadFile(binPath)
		if err != nil || bi.Main.Path == "" {
			continue
		}
		pkgBase := strings.TrimSuffix(t.InstallURL, "@latest")
		pkgBase = strings.TrimSuffix(pkgBase, "/...")
		out[t.Name] = localGoBinaryInfo{
			binPath: binPath,
			modPath: bi.Main.Path,
			version: bi.Main.Version,
			matches: pkgBase == bi.Main.Path || strings.HasPrefix(pkgBase, bi.Main.Path+"/"),
		}
	}
	return out
}

func resolveLatestVersionsForCandidates(ctx *SetupContext, candidates []tools.ToolInfo, localInfo map[string]localGoBinaryInfo) map[string]string {
	seen := make(map[string]bool)
	var queries []string
	for _, t := range candidates {
		loc := localInfo[t.Name]
		if !loc.matches || loc.modPath == "" || loc.version == "" || loc.version == "(devel)" {
			continue
		}
		if !seen[loc.modPath] {
			seen[loc.modPath] = true
			queries = append(queries, loc.modPath+"@latest")
		}
	}
	if len(queries) == 0 {
		return nil
	}
	return fetchLatestGoModuleVersions(ctx, queries)
}

func fetchLatestGoModuleVersions(ctx *SetupContext, queries []string) map[string]string {
	parentCtx := setupCtx(ctx)
	if parentCtx.Err() != nil || len(queries) == 0 {
		return nil
	}
	queryCtx, cancel := context.WithTimeout(parentCtx, 45*time.Second)
	defer cancel()

	args := append([]string{"list", "-e", "-m", "-json"}, queries...)
	cmd := exec.CommandContext(queryCtx, "go", args...)
	cmd.Dir = os.TempDir()
	cmd.Env = append(os.Environ(), "GOWORK=off")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		logSetupEvent(ctx, "go-version-check", stderr.String(), err)
		if stdout.Len() == 0 {
			return nil
		}
	}

	versions := make(map[string]string, len(queries))
	dec := json.NewDecoder(&stdout)
	for {
		var mod struct {
			Path    string `json:"Path"`
			Version string `json:"Version"`
			Error   *struct {
				Err string `json:"Err"`
			} `json:"Error"`
		}
		if err := dec.Decode(&mod); err != nil {
			if err != io.EOF {
				logSetupEvent(ctx, "go-version-check-decode", "", err)
			}
			break
		}
		if mod.Error == nil && mod.Path != "" && mod.Version != "" && mod.Version != "latest" {
			versions[mod.Path] = mod.Version
		}
	}
	return versions
}

func runGoToolWorkerPool(ctx *SetupContext, tracker *progress.Tracker, toInstall []goToolInstall) {
	if len(toInstall) == 0 {
		return
	}
	if setupCtx(ctx).Err() != nil {
		tracker.Fail(toInstall[0].name, "cancelled")
		return
	}

	workers := min(maxConcurrentGoInstalls, len(toInstall))
	jobs := make(chan goToolInstall)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				if setupCtx(ctx).Err() != nil {
					return
				}
				tracker.Start(t.name)
				if err := installGoTool(ctx, t.name, t.url); err != nil {
					tracker.Fail(t.name, err.Error())
					continue
				}
				if t.prevVer != "" && t.nextVer != "" && t.prevVer != t.nextVer {
					logSetupEvent(ctx, t.name+" (version)", fmt.Sprintf("%s -> %s", t.prevVer, t.nextVer), nil)
				}
				tracker.Complete(t.name)
			}
		}()
	}

	for _, t := range toInstall {
		if setupCtx(ctx).Err() != nil {
			break
		}
		select {
		case jobs <- t:
		case <-setupCtx(ctx).Done():
		}
	}
	close(jobs)
	wg.Wait()
}

// installGoTool runs `go install -v <url>` without timeout.
func installGoTool(ctx *SetupContext, name, url string) error {
	return ctx.RunCommand(name, "go", "install", "-v", url)
}

func maybeUpdateNucleiTemplates(ctx *SetupContext) bool {
	nucleiFound := false
	for _, t := range tools.GoInstallableTools() {
		if t.Name == "nuclei" {
			if ok, _ := t.CheckStatus(); ok {
				nucleiFound = true
			}
		}
	}
	if !nucleiFound {
		return true
	}
	progress.ItemPending("Updating nuclei templates...")
	if err := downloadNucleiTemplates(ctx); err != nil {
		progress.ItemFail("nuclei templates update", err.Error())
		return false
	}
	progress.ItemOK("nuclei templates update")
	return true
}

// downloadNucleiTemplates runs nuclei -update-templates to populate the templates directory.
func downloadNucleiTemplates(ctx *SetupContext) error {
	nucleiPath := ""
	if p, errLook := exec.LookPath("nuclei"); errLook == nil {
		nucleiPath = p
	} else if gopath, err := resolveGOPATH(); err == nil {
		candidate := filepath.Join(gopath, "bin", "nuclei")
		if _, errStat := os.Stat(candidate); errStat == nil {
			nucleiPath = candidate
		}
	}

	if nucleiPath == "" {
		return fmt.Errorf("nuclei binary not found")
	}

	return ctx.RunCommand("nuclei-templates", nucleiPath, "-update-templates")
}
