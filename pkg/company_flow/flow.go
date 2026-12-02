// Package company_flow implements the Company Reconnaissance Workflow.
// It mirrors the wildcard_flow architecture: the CLI (cli/company.go) is a
// thin shim that builds a RunConfig and calls Run(). All scan logic lives here.
//
// Steps:
//  1. ASN & Network Range Discovery (Metabigor)
//  2. Root Domain Discovery (Amass Intel)
//  3. Cloud Enumeration (Cloud Enum)
package company_flow

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/flowkit"
	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/notify"
	"github.com/vishnu303/argus/pkg/orchestrate"
	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/scan"
	"github.com/vishnu303/argus/pkg/tools"
	"github.com/vishnu303/argus/utils"
)

// ─────────────────────────────────────────────────────────────
// RunConfig — supplied by cli/company.go
// ─────────────────────────────────────────────────────────────

// RunConfig holds every option the CLI passes into the workflow.
type RunConfig struct {
	Company   string
	ResultDir string
	Mode      string
	Verbose   bool
	Cfg       *config.Config

	SkipMetabigor  bool
	SkipAmassIntel bool
	SkipCloudEnum  bool
	ResumeScanID   int64
	SaveLog        bool
}

// ─────────────────────────────────────────────────────────────
// Ctx — shared state passed to every step function
// ─────────────────────────────────────────────────────────────

// Ctx is the shared execution context for the company scan workflow.
type Ctx struct {
	GoCtx     context.Context
	Cancel    context.CancelFunc
	ScanID    int64
	Company   string
	ResultDir string
	StartTime time.Time

	// Tool toolbox
	Tb *tools.ToolBox

	// State tracking (F18)
	StateMgr *scan.Manager
	State    *scan.State

	// Notifications
	Notifier           *notify.Notifier
	NotifyStepComplete bool

	// Step counters (updated by each step, kept for backward compat
	// with step functions that increment c.Completed/c.Failed)
	Total     int
	Completed int
	Failed    int

	// Skip flags
	SkipMetabigor  bool
	SkipAmassIntel bool
	SkipCloudEnum  bool

	// Full config (needed for amass timeout, tool overrides)
	Cfg *config.Config

	// File logging (L5)
	LogFilePath string
}

// cancelled returns true when the parent context has been cancelled.
func (c *Ctx) cancelled() bool {
	return c.GoCtx.Err() != nil
}

// ─────────────────────────────────────────────────────────────
// Run — main entry point (called by cli/company.go)
// ─────────────────────────────────────────────────────────────

// Run executes the full Company Reconnaissance Workflow.
func Run(cfg RunConfig) error {
	_, err := RunWithDomains(cfg)
	return err
}

// RunWithDomains executes the Company Reconnaissance Workflow and returns
// the deduplicated, validated root domains discovered in root_domains.txt.
func RunWithDomains(cfg RunConfig) ([]string, error) {
	startTime := time.Now()

	// ── Context & signal plumbing ────────────────────────────
	goCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	orchestrate.HandleSignals(goCtx, cancel)

	// ── Database record ──────────────────────────────────────
	effectiveProxy := ""
	effectiveRateLimit := 0
	if cfg.Cfg != nil {
		effectiveProxy = cfg.Cfg.General.Proxy
		effectiveRateLimit = cfg.Cfg.RateLimits.GlobalRPS
	}
	configJSON, _ := json.Marshal(map[string]interface{}{
		"target":           cfg.Company,
		"skip_metabigor":   cfg.SkipMetabigor,
		"skip_amass_intel": cfg.SkipAmassIntel,
		"skip_cloud_enum":  cfg.SkipCloudEnum,
		"proxy":            effectiveProxy,
		"rate_limit":       effectiveRateLimit,
		"save_log":         cfg.SaveLog,
	})

	stateMgr := scan.NewManager(paths.StateDir())
	scanID, scanState, err := prepareCompanyScan(&cfg, stateMgr, configJSON)
	if err != nil {
		return nil, err
	}

	if cfg.ResultDir != "" {
		if err := os.MkdirAll(cfg.ResultDir, 0755); err != nil {
			return nil, fmt.Errorf("cannot create result dir %q: %w", cfg.ResultDir, err)
		}
	}

	// ── File logging ──────────────────────────────────────
	logFilePath, closeLog := initCompanyFileLog(cfg.SaveLog, cfg.Company, scanID, startTime)
	defer closeLog()

	// ── Scan header & state ──────────────────────────────────
	logger.ScanHeader("Company", cfg.Company, scanID)
	logger.InitScanUI(len(scan.CompanySteps))

	if scanState == nil {
		created, err := stateMgr.CreateState(scanID, cfg.Company, "company", cfg.ResultDir, len(scan.CompanySteps), configJSON)
		if err != nil {
			if scanID > 0 {
				_ = database.UpdateScanStatus(scanID, database.StatusFailed)
			}
			return nil, fmt.Errorf("cannot create scan state: %w", err)
		}
		scanState = created
	} else {
		logger.Info("Resuming company scan #%d (%.1f%% complete, %d/%d steps done)",
			scanID, scanState.Progress(), len(scanState.CompletedSteps), scanState.TotalSteps)
	}

	// ── Runner, ToolBox & Notifier ──────────────────────────
	infra := orchestrate.NewInfra(cfg.Mode, cfg.Verbose, cfg.Cfg)
	infra.ToolBox.WithResultDir(cfg.ResultDir)

	// ── Build shared Ctx ─────────────────────────────────────
	c := &Ctx{
		GoCtx:              goCtx,
		Cancel:             cancel,
		ScanID:             scanID,
		Company:            cfg.Company,
		ResultDir:          cfg.ResultDir,
		StartTime:          startTime,
		Tb:                 infra.ToolBox,
		StateMgr:           stateMgr,
		State:              scanState,
		Notifier:           infra.Notifier,
		NotifyStepComplete: cfg.Cfg != nil && cfg.Cfg.Notifications.StepComplete,
		SkipMetabigor:      cfg.SkipMetabigor,
		SkipAmassIntel:     cfg.SkipAmassIntel,
		SkipCloudEnum:      cfg.SkipCloudEnum,
		Cfg:                cfg.Cfg,
		LogFilePath:        logFilePath,
	}

	// Wire notification logging (FileDebug no-ops if --log is inactive)
	if c.Notifier != nil {
		c.Notifier.LogFunc = logger.FileDebug
		c.Notifier.Done = goCtx.Done()
	}

	// ── Execute steps ────────────────────────────────────────
	for _, step := range []struct {
		name string
		fn   flowkit.StepFunc[Ctx]
	}{
		{"metabigor", stepMetabigor},
		{"amass_intel", stepAmassIntel},
		{"cloud_enum", stepCloudEnum},
	} {
		if executeStep(c, step.name, step.fn) {
			finalizeScan(c, database.StatusCancelled)
			return nil, nil
		}
	}

	finalizeScan(c, database.StatusCompleted)
	return DiscoverRootDomains(c.ResultDir), nil
}

// DiscoverRootDomains reads root_domains.txt from resultDir and returns
// unique, validated lowercase root domains in first-seen order.
func DiscoverRootDomains(resultDir string) []string {
	if resultDir == "" {
		return nil
	}
	path := filepath.Join(resultDir, "root_domains.txt")
	lines, err := utils.ReadNonEmptyLines(path)
	if err != nil || len(lines) == 0 {
		return nil
	}
	var domains []string
	seen := make(map[string]bool)
	for _, line := range lines {
		for _, tok := range strings.Fields(line) {
			d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(tok), "."))
			if d == "" || seen[d] || utils.ValidateDomain(d) != nil {
				continue
			}
			seen[d] = true
			domains = append(domains, d)
		}
	}
	return domains
}

func prepareCompanyScan(cfg *RunConfig, stateMgr *scan.Manager, configJSON []byte) (int64, *scan.State, error) {
	if cfg.ResumeScanID > 0 {
		loaded, err := stateMgr.LoadState(cfg.ResumeScanID)
		if err != nil {
			return 0, nil, fmt.Errorf("cannot resume company scan #%d: %w", cfg.ResumeScanID, err)
		}
		if loaded.Type != "company" {
			return 0, nil, fmt.Errorf("scan #%d is of type %q, expected \"company\"", cfg.ResumeScanID, loaded.Type)
		}
		if loaded.Target != cfg.Company {
			return 0, nil, fmt.Errorf("target mismatch for resumed scan #%d: state target is %q, requested %q", cfg.ResumeScanID, loaded.Target, cfg.Company)
		}
		if loaded.ResultDir != "" && loaded.ResultDir != cfg.ResultDir {
			logger.Warning("Result directory mismatch for resumed scan #%d: adopting state directory %q.", cfg.ResumeScanID, loaded.ResultDir)
			cfg.ResultDir = loaded.ResultDir
		}
		restoreCompanyResumeOptions(loaded, cfg)
		_ = database.UpdateScanStatus(cfg.ResumeScanID, database.StatusRunning)
		return cfg.ResumeScanID, loaded, nil
	}

	dbScan, err := database.CreateScan(cfg.Company, "company", cfg.ResultDir, string(configJSON))
	if err != nil || dbScan == nil {
		if err == nil {
			err = fmt.Errorf("nil scan returned")
		}
		return 0, nil, fmt.Errorf("failed to create scan record: %w", err)
	}
	return dbScan.ID, nil, nil
}

func initCompanyFileLog(saveLog bool, company string, scanID int64, startTime time.Time) (string, func()) {
	if !saveLog {
		return "", func() {}
	}
	timestamp := startTime.Format("20060102_150405")
	logFileName := fmt.Sprintf("%s_%d_%s.log", company, scanID, timestamp)
	logFilePath := filepath.Join(paths.LogsDir(), logFileName)
	if err := logger.InitFileLog(logFilePath); err != nil {
		logger.Warning("Could not open log file: %v", err)
		return "", func() {}
	}
	logger.WriteLogHeader(company, scanID, logFilePath)
	logger.Info("Scan log: %s", logFilePath)
	return logFilePath, logger.CloseFileLog
}

func restoreCompanyResumeOptions(state *scan.State, cfg *RunConfig) {
	if state == nil || cfg == nil || len(state.Config) == 0 {
		return
	}
	var persisted map[string]any
	if err := json.Unmarshal(state.Config, &persisted); err != nil || persisted == nil {
		return
	}
	for key, target := range map[string]*bool{
		"skip_metabigor":   &cfg.SkipMetabigor,
		"skip_amass_intel": &cfg.SkipAmassIntel,
		"skip_cloud_enum":  &cfg.SkipCloudEnum,
		"save_log":         &cfg.SaveLog,
	} {
		if v, ok := persisted[key].(bool); ok && !*target {
			*target = v
		}
	}
	restoreCompanyCfgOverrides(persisted, cfg)
}

func restoreCompanyCfgOverrides(persisted map[string]any, cfg *RunConfig) {
	if cfg.Cfg == nil {
		return
	}
	cfgCopy := *cfg.Cfg
	changed := false
	if v, ok := persisted["proxy"].(string); ok && v != "" && cfgCopy.General.Proxy == "" {
		cfgCopy.General.Proxy = v
		changed = true
	}
	if v, ok := persisted["rate_limit"].(float64); ok && int(v) > 0 && cfgCopy.RateLimits.GlobalRPS <= 0 {
		cfgCopy.RateLimits.GlobalRPS = int(v)
		changed = true
	}
	if changed {
		cfg.Cfg = &cfgCopy
	}
}

// executeStep runs a company step function through the shared flowkit
// contract. Already-completed steps are skipped on resume, and cancelled
// executions leave the step incomplete.
func executeStep(c *Ctx, stepName string, fn flowkit.StepFunc[Ctx]) bool {
	stepNumber, stepDescription := companyStepMeta(stepName)
	if c.State != nil && c.State.IsStepCompleted(stepName) {
		logger.StepHeader("Step %d: %s [RESUMED — skipping]", stepNumber, stepDescription)
		c.Total++
		c.Completed++
		return c.cancelled()
	}

	completedBefore := c.Completed
	res := flowkit.ExecuteStep(c, stepName, fn, c.StateMgr, c.State)

	if !c.cancelled() && !res.Cancelled && c.Completed > completedBefore && res.Err == nil {
		// Step succeeded — mark in scan state
		if c.State != nil && c.StateMgr != nil {
			if err := c.StateMgr.MarkStepComplete(c.State, stepName); err != nil {
				logger.Warning("Failed to mark step %s complete: %v", stepName, err)
			}
		}
		notifyStepCompletion(c, stepNumber, stepName, stepDescription)
	}

	return res.Cancelled
}

// companyStepMeta returns (1-based number, description) for a company step name.
func companyStepMeta(stepName string) (int, string) {
	for i, s := range scan.CompanySteps {
		if s.Name == stepName {
			return i + 1, s.Description
		}
	}
	return 0, stepName
}

func notifyStepCompletion(c *Ctx, stepNumber int, stepName, stepDescription string) {
	if c.Notifier == nil || !c.NotifyStepComplete {
		return
	}

	if err := c.Notifier.SendStepComplete(notify.StepComplete{
		Target:          c.Company,
		ScanID:          c.ScanID,
		ScanType:        "company",
		StepName:        stepName,
		StepDescription: stepDescription,
		StepNumber:      stepNumber,
		TotalSteps:      len(scan.CompanySteps),
		Duration:        time.Since(c.StartTime),
		FindingsCount:   countFindingsForStep(c, stepName),
		Timestamp:       time.Now(),
	}); err != nil {
		logger.Warning("Failed to send step completion notification: %v", err)
	}
}

// countFindingsForStep counts findings produced by a company step from its
// output files. Exported for tests via test_exports.go.
func countFindingsForStep(c *Ctx, stepName string) int {
	countLines := func(files ...string) int {
		total := 0
		for _, file := range files {
			if count, err := utils.CountFileLines(file); err == nil {
				total += count
			}
		}
		return total
	}

	switch stepName {
	case "metabigor":
		return countLines(filepath.Join(c.ResultDir, "asn_ranges.txt"))
	case "amass_intel":
		return countLines(filepath.Join(c.ResultDir, "root_domains.txt"))
	case "cloud_enum":
		return countLines(filepath.Join(c.ResultDir, "cloud_enum.json"))
	default:
		return 0
	}
}

// ─────────────────────────────────────────────────────────────
// finalizeScan — persist summary, list output files, hints
// ─────────────────────────────────────────────────────────────

func finalizeScan(c *Ctx, status string) {
	duration := time.Since(c.StartTime)

	if c.ScanID > 0 {
		if err := database.UpdateScanStatus(c.ScanID, status); err != nil {
			logger.Warning("Failed to update scan status: %v", err)
		}
	}

	// Clean up state file on completion
	if status == database.StatusCompleted && c.State != nil && c.StateMgr != nil {
		_ = c.StateMgr.DeleteState(c.ScanID)
	}

	stats := companySummaryStats(c)

	// Count non-empty output files
	entries, dirErr := os.ReadDir(c.ResultDir)
	if dirErr == nil {
		if count := countNonEmptyFiles(entries); count > 0 {
			stats = append(stats, logger.Stat{Label: "Output files", Value: fmt.Sprintf("%d", count)})
		}
	}

	logger.ScanSummary(status, c.Company, c.ScanID, duration, stats)
	logger.Success("Results saved in: %s", c.ResultDir)

	// List output files with sizes
	if dirErr == nil {
		printOutputFiles(entries)
	}

	if c.ScanID > 0 {
		hints := []string{
			fmt.Sprintf("argus scans show %d    # View scan details", c.ScanID),
			"argus wildcard -d <discovered-domain>  # Run full recon on discovered domains",
		}
		if c.LogFilePath != "" {
			hints = append([]string{fmt.Sprintf("cat %s  # full scan log", c.LogFilePath)}, hints...)
		}
		logger.NextSteps(hints)
	}
}

// companySummaryStats builds the step-completion stats shown in the scan summary.
func companySummaryStats(c *Ctx) []logger.Stat {
	completedCount := c.Completed
	totalCount := c.Total
	if c.State != nil {
		completedCount = len(c.State.CompletedSteps)
		totalCount = c.State.TotalSteps
	}
	stats := []logger.Stat{
		{Label: "Steps completed", Value: fmt.Sprintf("%d/%d", completedCount, totalCount)},
	}
	if c.Failed > 0 {
		stats = append(stats, logger.Stat{Label: "Failed", Value: fmt.Sprintf("%d", c.Failed)})
	}
	return stats
}

// countNonEmptyFiles returns how many of the entries are regular files with content.
func countNonEmptyFiles(entries []os.DirEntry) int {
	count := 0
	for _, e := range entries {
		if !e.IsDir() {
			if info, _ := e.Info(); info != nil && info.Size() > 0 {
				count++
			}
		}
	}
	return count
}

// printOutputFiles lists non-empty output files with their sizes.
func printOutputFiles(entries []os.DirEntry) {
	for _, e := range entries {
		if !e.IsDir() {
			if info, _ := e.Info(); info != nil && info.Size() > 0 {
				logger.Print("  %s▸ %s (%s)%s\n", logger.Dim, e.Name(), utils.FormatSize(info.Size()), logger.Reset)
			}
		}
	}
}

// ─────────────────────────────────────────────────────────────
