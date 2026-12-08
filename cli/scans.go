package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	cf "github.com/vishnu303/argus/pkg/company_flow"
	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/scan"
	wf "github.com/vishnu303/argus/pkg/wildcard_flow"
	"github.com/vishnu303/argus/utils"
)

var scansCmd = &cobra.Command{
	Use:   "scans",
	Short: "Manage and view scan history",
	Long:  `View, resume, or delete past scans stored in the database.`,
}

var scansListCmd = &cobra.Command{
	Use:   "list",
	Short: "List recent scans",
	Run:   runScansList,
}

var scansShowCmd = &cobra.Command{
	Use:   "show [scan_id]",
	Short: "Show details of a specific scan",
	Args:  cobra.ExactArgs(1),
	Run:   runScansShow,
}

var scansResumeCmd = &cobra.Command{
	Use:   "resume [scan_id]",
	Short: "Resume an interrupted scan",
	Args:  cobra.ExactArgs(1),
	Run:   runScansResume,
}

var scansDeleteCmd = &cobra.Command{
	Use:   "delete [scan_id]",
	Short: "Delete a scan and its data",
	Args:  cobra.ExactArgs(1),
	Run:   runScansDelete,
}

var (
	listLimit       int
	listTarget      string
	resumeProxy     string
	resumeRateLimit int
	resumeCookie    string
	resumeHeaders   []string
	resumeToken     string
	resumeAutoProxy bool
)

func resetResumeFlags() {
	resumeProxy = ""
	resumeRateLimit = 0
	resumeCookie = ""
	resumeHeaders = nil
	resumeToken = ""
	resumeAutoProxy = false
}

func init() {
	scansListCmd.Flags().IntVarP(&listLimit, "limit", "n", 20, "Number of scans to show")
	scansListCmd.Flags().StringVarP(&listTarget, "target", "t", "", "Filter by target domain")

	scansResumeCmd.Flags().StringVar(&resumeProxy, "proxy", "", "Proxy URL for target-facing tools (e.g., socks5://127.0.0.1:9050)")
	scansResumeCmd.Flags().IntVar(&resumeRateLimit, "rate-limit", 0, "Global rate limit (requests/sec) for all tools (0 = per-tool defaults)")
	scansResumeCmd.Flags().StringVar(&resumeCookie, "cookie", "", "Custom session cookie string")
	scansResumeCmd.Flags().StringArrayVarP(&resumeHeaders, "header", "H", nil, "Custom request header (can be repeated)")
	scansResumeCmd.Flags().StringVar(&resumeToken, "token", "", "Bearer token shorthand")
	scansResumeCmd.Flags().BoolVar(&resumeAutoProxy, "auto-proxy", false, "Auto-scrape free proxies and rotate IPs")
	scansResumeCmd.PostRun = func(cmd *cobra.Command, args []string) { resetResumeFlags() }

	scansCmd.AddCommand(scansListCmd)
	scansCmd.AddCommand(scansShowCmd)
	scansCmd.AddCommand(scansResumeCmd)
	scansCmd.AddCommand(scansDeleteCmd)
	rootCmd.AddCommand(scansCmd)
}

func runScansList(cmd *cobra.Command, args []string) {
	var scans []database.Scan
	var err error

	if listTarget != "" {
		scans, err = database.GetScansByTarget(listTarget)
	} else {
		scans, err = database.GetRecentScans(listLimit)
	}

	if err != nil {
		logger.Error("Failed to fetch scans: %v", err)
		return
	}

	if len(scans) == 0 {
		logger.Info("No scans found.")
		return
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	logger.TableHeader(w, "ID", "TARGET", "TYPE", "STATUS", "STARTED", "DURATION")

	var mgr *scan.Manager
	for _, s := range scans {
		duration := "-"
		if s.CompletedAt != nil {
			duration = s.CompletedAt.Sub(s.StartedAt).Round(time.Second).String()
		} else if s.Status == database.StatusRunning {
			duration = time.Since(s.StartedAt).Round(time.Second).String() + " (running)"
		}

		status := logger.ColorStatus(s.Status)
		if s.Status == database.StatusRunning {
			if mgr == nil {
				mgr = scan.NewManager(paths.StateDir())
			}
			if st, err := mgr.LoadState(s.ID); err == nil {
				pct := st.Progress()
				status += " " + logger.Bar(pct, 8) + fmt.Sprintf(" %d%%", int(pct))
			}
		}

		logger.TableRow(w,
			fmt.Sprintf("%d", s.ID),
			utils.Truncate(s.Target, utils.UITruncLen),
			s.Type,
			status,
			s.StartedAt.Format("2006-01-02 15:04"),
			duration,
		)
	}
	w.Flush()
}

func runScansShow(cmd *cobra.Command, args []string) {
	scanID, ok := parseScanIDArg(args[0])
	if !ok {
		return
	}

	s, err := database.GetScan(scanID)
	if err != nil {
		logger.Error("Scan not found: %v", err)
		return
	}

	stats, err := database.GetScanStats(scanID)
	if err != nil {
		logger.Error("Failed to get stats: %v", err)
		return
	}

	lines := []string{
		fmt.Sprintf("%s%-10s%s %s", logger.Dim, "Target", logger.Reset, s.Target),
		fmt.Sprintf("%s%-10s%s %s", logger.Dim, "Type", logger.Reset, s.Type),
		fmt.Sprintf("%s%-10s%s %s", logger.Dim, "Status", logger.Reset, logger.ColorStatus(s.Status)),
		fmt.Sprintf("%s%-10s%s %s", logger.Dim, "Started", logger.Reset, s.StartedAt.Format("2006-01-02 15:04:05")),
	}
	if s.CompletedAt != nil {
		lines = append(lines,
			fmt.Sprintf("%s%-10s%s %s", logger.Dim, "Completed", logger.Reset, s.CompletedAt.Format("2006-01-02 15:04:05")),
			fmt.Sprintf("%s%-10s%s %s", logger.Dim, "Duration", logger.Reset, s.CompletedAt.Sub(s.StartedAt).Round(time.Second)),
		)
	}
	lines = append(lines, fmt.Sprintf("%s%-10s%s %s", logger.Dim, "Results", logger.Reset, s.ResultDir))
	logger.Box(fmt.Sprintf("SCAN #%d", s.ID), lines)

	logger.Section("Statistics")
	logger.Result(stats.LiveSubdomains, "live subdomains (%d total)", stats.TotalSubdomains)
	logger.Result(stats.TotalPorts, "open ports")
	logger.Result(stats.TotalURLs, "URLs discovered")
	logger.Result(stats.TotalEndpoints, "endpoints discovered")

	if len(stats.Vulnerabilities) > 0 {
		logger.Section("Vulnerabilities")
		sevRank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
		sevs := make([]string, 0, len(stats.Vulnerabilities))
		for sev := range stats.Vulnerabilities {
			sevs = append(sevs, sev)
		}
		sort.Slice(sevs, func(i, j int) bool {
			ri, oki := sevRank[sevs[i]]
			rj, okj := sevRank[sevs[j]]
			if !oki {
				ri = 99
			}
			if !okj {
				rj = 99
			}
			return ri < rj
		})
		for _, sev := range sevs {
			logger.ResultSev(sev, stats.Vulnerabilities[sev], "%s findings", sev)
		}
	}

	// Show top 5 critical/high vulns
	vulns, _ := database.GetVulnerabilities(scanID)
	var top []database.Vulnerability
	for _, v := range vulns {
		if v.Severity == "critical" || v.Severity == "high" {
			top = append(top, v)
		}
	}
	if len(top) > 0 {
		logger.Section("Top Critical/High Findings")
		for i, v := range top {
			if i >= 5 {
				break
			}
			logger.Print("  %s●%s %s%s%s %s· %s%s\n",
				logger.SevColor(v.Severity), logger.Reset,
				logger.Bold, v.Name, logger.Reset,
				logger.Dim, v.Host, logger.Reset)
		}
		if len(top) > 5 {
			logger.Print("  %s… and %d more critical/high vulnerabilities%s\n", logger.Dim, len(top)-5, logger.Reset)
		}
	}
}

func runScansResume(cmd *cobra.Command, args []string) {
	scanID, ok := parseScanIDArg(args[0])
	if !ok {
		return
	}
	resumeScanByID(scanID)
}

func resumeScanByID(scanID int64) {
	mgr := scan.NewManager(paths.StateDir())

	state, err := mgr.LoadState(scanID)
	if err != nil {
		logger.Error("Cannot resume scan: %v", err)
		logger.Info("Scan may have completed or state file was deleted.")
		return
	}

	if !state.CanResume() {
		logger.Error("Scan #%d cannot be resumed (completed or not started)", scanID)
		return
	}

	logger.Section("Resuming Scan #%d", scanID)
	printResumeState(state)

	opts := parseResumeOpts(state.Config)

	switch state.Type {
	case "wildcard":
		resumeWildcardScan(scanID, state, opts)
	case "company":
		resumeCompanyScan(scanID, state, opts)
	default:
		logger.Error("Resume not supported for scan type: %s", state.Type)
	}
}

type resumeOpts map[string]any

func parseResumeOpts(raw []byte) resumeOpts {
	var opts map[string]any
	if err := json.Unmarshal(raw, &opts); err != nil {
		logger.Warning("Could not parse stored config: %v — resuming with default flags", err)
		return resumeOpts{}
	}
	return resumeOpts(opts)
}

func (o resumeOpts) boolVal(key string) bool {
	v, _ := o[key].(bool)
	return v
}

func (o resumeOpts) boolDefaultVal(key string, def bool) bool {
	if v, ok := o[key].(bool); ok {
		return v
	}
	return def
}

func (o resumeOpts) strVal(key string) string {
	v, _ := o[key].(string)
	return v
}

func (o resumeOpts) intVal(key string) int {
	if v, ok := o[key].(float64); ok {
		return int(v)
	}
	return 0
}

func (o resumeOpts) hasHeaders(key string) bool {
	if o.boolVal(key) {
		return true
	}
	raw, exists := o[key]
	if !exists {
		return false
	}
	slice, ok := raw.([]any)
	return ok && len(slice) > 0
}

func buildResumeWildcardConfig(scanID int64, state *scan.State, opts resumeOpts) wf.RunConfig {
	// Auth material is persisted as presence flags only (never values),
	// so authenticated resumes need the flags supplied again.
	hasCLIAuth := resumeCookie != "" || len(resumeHeaders) > 0 || resumeToken != ""
	if !hasCLIAuth && (opts.boolVal("custom_cookie") || opts.boolVal("custom_token") || opts.hasHeaders("custom_headers")) {
		logger.Warning("Original scan used --cookie/--header/--token authentication; pass them again to resume with authentication.")
	}

	effProxy := resumeProxy
	if effProxy == "" {
		effProxy = opts.strVal("proxy")
	}
	effRateLimit := resumeRateLimit
	if effRateLimit <= 0 {
		effRateLimit = opts.intVal("rate_limit")
	}
	overrideConfigOverrides(effProxy, effRateLimit)

	effAutoProxy := opts.boolVal("auto_proxy") || resumeAutoProxy

	// Resolve GitHub token from config file (token not stored in state for security)
	token := ""
	if Cfg != nil {
		if t := Cfg.GetAPIKey("github"); t != "" {
			token = t
		}
	}

	return wf.RunConfig{
		Domain:          state.Target,
		ResultDir:       state.ResultDir,
		Mode:            Mode,
		Verbose:         Verbose,
		Cfg:             Cfg,
		SkipAmass:       opts.boolVal("skip_amass"),
		SkipNuclei:      opts.boolVal("skip_nuclei"),
		SkipNaabu:       opts.boolVal("skip_naabu"),
		SkipCrawl:       opts.boolVal("skip_crawl"),
		SkipTakeovers:   opts.boolVal("skip_takeovers"),
		SkipDalfox:      opts.boolVal("skip_dalfox"),
		SkipUncover:     opts.boolVal("skip_uncover"),
		SkipTlsx:        opts.boolVal("skip_tlsx"),
		SkipX8:          opts.boolVal("skip_x8"),
		SkipShuffleDNS:  opts.boolVal("skip_shuffledns"),
		SkipFingerprint: opts.boolVal("skip_fingerprint"),
		SkipJS:          opts.boolVal("skip_js"),
		WordlistPath:    opts.strVal("wordlist"),
		DNSWordlistPath: opts.strVal("dns_wordlist"),
		ResolversPath:   opts.strVal("resolvers"),
		GitHubToken:     token,
		ResumeScanID:    scanID,
		GenerateReport:  opts.boolDefaultVal("generate_report", true),
		SaveLog:         opts.boolVal("save_log"),
		CustomCookie:    resumeCookie,
		CustomHeaders:   resumeHeaders,
		CustomToken:     resumeToken,
		AutoProxy:       effAutoProxy,
	}
}

func resumeWildcardScan(scanID int64, state *scan.State, opts resumeOpts) {
	if err := wf.Run(buildResumeWildcardConfig(scanID, state, opts)); err != nil {
		logger.Error("Resume failed: %v", err)
	}
}

func resumeCompanyScan(scanID int64, state *scan.State, opts resumeOpts) {
	effProxy := resumeProxy
	if effProxy == "" {
		effProxy = opts.strVal("proxy")
	}
	effRateLimit := resumeRateLimit
	if effRateLimit <= 0 {
		effRateLimit = opts.intVal("rate_limit")
	}
	overrideConfigOverrides(effProxy, effRateLimit)

	if err := cf.Run(cf.RunConfig{
		Company:        state.Target,
		ResultDir:      state.ResultDir,
		Mode:           Mode,
		Verbose:        Verbose,
		Cfg:            Cfg,
		SkipMetabigor:  opts.boolVal("skip_metabigor"),
		SkipAmassIntel: opts.boolVal("skip_amass_intel"),
		SkipCloudEnum:  opts.boolVal("skip_cloud_enum"),
		ResumeScanID:   scanID,
		SaveLog:        opts.boolVal("save_log"),
	}); err != nil {
		logger.Error("Resume failed: %v", err)
	}
}

func printResumeState(state *scan.State) {
	logger.Info("Target: %s", state.Target)
	logger.Info("Progress: %.1f%% (%d/%d steps)", state.Progress(), len(state.CompletedSteps), state.TotalSteps)

	if nextStep := state.GetNextStep(); nextStep != nil {
		logger.Info("Next step: %s", nextStep.Description)
	}

	logger.Info("\nCompleted steps:")
	for _, step := range state.CompletedSteps {
		logger.Success("  %s", step)
	}

	if len(state.FailedSteps) > 0 {
		logger.Warning("\nFailed steps:")
		for _, fs := range state.FailedSteps {
			logger.Error("  %s: %s (retries: %d)", fs.Name, fs.Error, fs.Retries)
		}
	}
}

func runScansDelete(cmd *cobra.Command, args []string) {
	scanID, ok := parseScanIDArg(args[0])
	if !ok {
		return
	}

	s, err := database.GetScan(scanID)
	if err != nil {
		logger.Error("Scan not found: %v", err)
		return
	}

	logger.Warning("This will delete scan #%d for %s", s.ID, s.Target)
	logger.Warning("This action cannot be undone.")

	logger.Info("Deleting scan data...")

	if err := database.DeleteScan(scanID); err != nil {
		logger.Error("Failed to delete scan #%d: %v", scanID, err)
		return
	}
	_ = scan.NewManager(paths.StateDir()).DeleteState(scanID)

	logger.Success("Scan #%d deleted", scanID)
}
