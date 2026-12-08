// Package wildcard_flow implements the Wildcard Reconnaissance Workflow.
// It is separated from the CLI layer (cli/wildcard.go) so that all scan
// logic lives outside cobra and can be tested or embedded independently.
//
// Each scan phase (passive enumeration, DNS, probing, etc.) has its own
// file. All phases share a single *Ctx that carries output paths, tool
// runners, scan state, and option flags.
package wildcard_flow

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
	"github.com/vishnu303/argus/pkg/ingest"
	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/metadata"
	"github.com/vishnu303/argus/pkg/notify"
	"github.com/vishnu303/argus/pkg/orchestrate"
	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/proxy_scraping"
	"github.com/vishnu303/argus/pkg/report"
	"github.com/vishnu303/argus/pkg/scan"
	"github.com/vishnu303/argus/pkg/scope"
	"github.com/vishnu303/argus/pkg/tools"
	"github.com/vishnu303/argus/utils"
)

// ─────────────────────────────────────────────────────────────
// RunConfig — supplied by cli/wildcard.go
// ─────────────────────────────────────────────────────────────

// RunConfig holds every option the CLI passes into the workflow.
type RunConfig struct {
	// Core
	Domain    string
	ResultDir string
	Mode      string
	Verbose   bool
	Cfg       *config.Config

	// Optional flags
	SkipAmass       bool
	SkipNuclei      bool
	SkipNaabu       bool
	SkipCrawl       bool
	SkipTakeovers   bool
	SkipDalfox      bool
	SkipUncover     bool
	SkipTlsx        bool
	SkipX8          bool
	SkipShuffleDNS  bool
	SkipFingerprint bool
	SkipJS          bool

	// Paths / tokens
	WordlistPath    string
	DNSWordlistPath string
	ResolversPath   string
	GitHubToken     string

	// Control parameters
	ResumeScanID int64

	// Post-scan
	GenerateReport bool

	// Logging
	// SaveLog controls whether scan output is mirrored to a log file in
	// ~/.argus/logs/ (plain text, ANSI stripped). The filename is
	// generated automatically as <domain>_<scanID>_<timestamp>.log.
	SaveLog bool

	// Playbook - Evasion & Auth Coverage
	CustomCookie  string
	CustomHeaders []string
	CustomToken   string

	// Proxy automation
	AutoProxy bool

	// ExplicitFlags tracks which CLI flags were explicitly provided so
	// `wildcard --resume` can restore persisted options for unset flags.
	ExplicitFlags map[string]bool
}

// ─────────────────────────────────────────────────────────────
// Files — all output file paths (keeps step funcs clean)
// ─────────────────────────────────────────────────────────────

// Files holds every output file path used across the workflow.
type Files struct {
	SubfinderOut           string
	AssetfinderOut         string
	Sublist3rOut           string
	AmassOut               string
	GithubSubsOut          string
	WaybackOut             string
	GauOut                 string
	UncoverOut             string
	UncoverHostsOut        string
	UncoverURLsOut         string
	ConsolidatedSubs       string
	HttpxInput             string
	DnsxOut                string
	DnsxPermOut            string
	ShufflednsOut          string
	ShufflednsDnsxOut      string
	HttpxOut               string
	HttpxLiveHosts         string
	HttpxLiveOrigins       string
	TlsxInput              string
	TlsxOut                string
	NaabuOut               string
	KatanaOut              string
	GospiderOut            string
	GoLinkFinderOut        string // deprecated: kept for resume compat
	JSEndpointsOut         string
	JSSecretsOut           string
	JSSubdomainsOut        string
	JSMetadataOut          string
	HakrawlerOut           string // deprecated: kept for resume compat
	X8Out                  string
	X8URLsOut              string
	AllURLsRaw             string
	AllURLsLive            string
	AllURLsLiveJSON        string
	JSURLsFile             string
	ROIMetadataTargets     string
	FfufOut                string
	FfufDiscoveredURLs     string
	NucleiOut              string
	NucleiURLTargets       string
	SubjackOut             string
	ParamURLsFile          string
	DalfoxOut              string
	HttpxTechOut           string
	NucleiWafOut           string
	NucleiMisconfigOut     string
	NucleiDASTOut          string
	TakeoverCandidates     string
	CnameRefreshOut        string // dedicated dnsx CNAME refresh (never clobbers DnsxOut)
	ProxyScrapingConfig    string // intermediate_files/proxy_scraping_config.toml
	ProxyPool              string // intermediate_files/proxy_pool.txt
	TlsSanNewSubs          string
	TlsSanHttpxOut         string
	TlsSanHttpxLive        string
	JSSubdomainsHttpxOut   string
	JSSubdomainsHttpxLive  string
	NaabuInput             string
	X8Input                string
	X8PrecheckOut          string
	OpenRedirectCandidates string
}

// newFiles builds all output paths from the result directory.
// Intermediate tool outputs go into intermediate_files/; the workflow
// reads and writes these during the scan. Final product files are
// exported into final_files/ by finalizeScan after all steps complete.
func newFiles(dir string) Files {
	iDir := filepath.Join(dir, "intermediate_files")
	j := func(name string) string { return filepath.Join(iDir, name) }
	// final_files/ paths for outputs that are also consumed as pipeline inputs
	fDir := filepath.Join(dir, "final_files")
	jf := func(name string) string { return filepath.Join(fDir, name) }
	return Files{
		SubfinderOut:       j("subfinder.txt"),
		AssetfinderOut:     j("assetfinder.txt"),
		Sublist3rOut:       j("sublist3r.txt"),
		AmassOut:           j("amass.txt"),
		GithubSubsOut:      j("github_subdomains.txt"),
		WaybackOut:         j("waybackurls.txt"),
		GauOut:             j("gau.txt"),
		UncoverOut:         j("uncover.json"),
		UncoverHostsOut:    j("uncover_hosts.txt"),
		UncoverURLsOut:     j("uncover_urls.txt"),
		ConsolidatedSubs:   j("all_subdomains.txt"),
		HttpxInput:         j("httpx_input.txt"),
		DnsxOut:            j("dnsx_resolved.json"),
		DnsxPermOut:        j("dnsx_permuted.json"),
		ShufflednsOut:      j("shuffledns_bruteforce.txt"),
		ShufflednsDnsxOut:  j("shuffledns_dnsx.json"),
		HttpxOut:           j("httpx_live.json"),
		HttpxLiveHosts:     j("httpx_live_hosts.txt"),
		HttpxLiveOrigins:   j("httpx_live_origins.txt"),
		TlsxInput:          j("tlsx_input.txt"),
		TlsxOut:            j("tlsx_certs.json"),
		NaabuOut:           j("naabu_ports.txt"),
		KatanaOut:          j("katana_urls.txt"),
		GospiderOut:        j("gospider_urls.txt"),
		GoLinkFinderOut:    j("golinkfinder_endpoints.txt"), // deprecated
		JSEndpointsOut:     j("js_endpoints.txt"),
		JSSecretsOut:       jf(utils.FileGFSecrets),
		JSSubdomainsOut:    j("js_new_subdomains.txt"),
		JSMetadataOut:      j("js_analysis_metadata.txt"),
		HakrawlerOut:       j("hakrawler_crawl.txt"),
		X8Out:              j("x8_params.json"),
		X8URLsOut:          j("x8_urls.txt"),
		AllURLsRaw:         j("all_urls_raw.txt"),
		AllURLsLive:        j("all_urls_live.txt"),
		AllURLsLiveJSON:    j("all_urls_live.json"),
		JSURLsFile:         j("js_urls.txt"),
		ROIMetadataTargets: j("roi_metadata_targets.txt"),
		FfufOut:            j("ffuf_results.json"),
		FfufDiscoveredURLs: j("ffuf_discovered_urls.txt"),
		// Nuclei JSON outputs go to final_files/ — they are product files
		NucleiOut: jf(utils.FileNucleiVulns),
		DalfoxOut: jf(utils.FileDalfoxXSS),
		// Nuclei working files (URL target lists) stay in intermediate_files/
		NucleiURLTargets:       j("nuclei_url_targets.txt"),
		SubjackOut:             j("subjack_takeovers.txt"),
		ParamURLsFile:          j("param_urls_live.txt"),
		HttpxTechOut:           jf("httpx_tech.json"),
		NucleiWafOut:           jf("nuclei_waf.json"),
		NucleiMisconfigOut:     jf("nuclei_misconfig.json"),
		NucleiDASTOut:          jf(utils.FileNucleiURLVulns),
		TakeoverCandidates:     j("takeover_candidates.txt"),
		CnameRefreshOut:        j("dnsx_cname_refresh.json"),
		ProxyScrapingConfig:    j("proxy_scraping_config.toml"),
		ProxyPool:              j("proxy_pool.txt"),
		TlsSanNewSubs:          j("tls_san_new_subs.txt"),
		TlsSanHttpxOut:         j("tls_san_httpx_out.json"),
		TlsSanHttpxLive:        j("tls_san_httpx_live.txt"),
		JSSubdomainsHttpxOut:   j("js_subdomains_httpx_out.json"),
		JSSubdomainsHttpxLive:  j("js_subdomains_httpx_live.txt"),
		NaabuInput:             j("naabu_input.txt"),
		X8Input:                j("x8_input.txt"),
		X8PrecheckOut:          j("x8_live_check.txt"),
		OpenRedirectCandidates: j("open_redirect_candidates.txt"),
	}
}

// ─────────────────────────────────────────────────────────────
// Ctx — shared state passed to every step function
// ─────────────────────────────────────────────────────────────

// Ctx is the shared execution context for the entire scan workflow.
// Every step function receives a *Ctx instead of a long parameter list.
//
// RunConfig is embedded so that all CLI-supplied options (skip flags,
// paths, tokens, etc.) are accessible directly via c.FieldName.
// Adding a new option to RunConfig automatically makes it available
// to every step function — no manual copy block needed.
type Ctx struct {
	RunConfig // embedded — carries all CLI options

	GoCtx     context.Context
	Cancel    context.CancelFunc
	SkipChan  chan struct{}
	ScanID    int64
	StartTime time.Time

	// Tools & infrastructure
	Tb          *tools.ToolBox
	StateMgr    *scan.Manager
	State       *scan.State
	Notifier    *notify.Notifier
	ScopeFilter *scope.Scope // compiled scope rules from config (nil = no filtering)

	// All file paths
	F Files

	// Notifications
	NotifyStepComplete bool

	// WAF evasion
	Proxy string // proxy URL for collector.go (from config or CLI override)

	// Log file path (set when SaveLog is true and file opened successfully)
	LogFilePath string

	// Proxy rotation
	Rotator            *proxy_scraping.Rotator // mubeng background process (nil if not using auto-proxy)
	AutoProxyActive    bool                    // true once auto-proxy rotation started (enables recovery after transient failures)
	ProxyTotalScraped  int                     // total proxies found during fetch phase
	ProxyTotalValid    int                     // proxies that passed target domain validation
	ProxyLastRefreshed time.Time               // timestamp of last proxy harvest/revalidation

	// Early passive WAF signals detected from Phase 2 (host -> WAF/CDN name)
	WAFHosts map[string]string

	// Findings
	FfufTotalFindings int // total valid fuzzing discoveries

	// Per-run step failure tracker so historical FailedSteps from a prior
	// run do not prevent clean completion/clearing on resume or --skip-*.
	stepFailedThisRun map[string]bool
}

// cancelled returns true when the parent context has been cancelled.
func (c *Ctx) cancelled() bool {
	return c.GoCtx != nil && c.GoCtx.Err() != nil
}

// urlSources returns the list of URL source files (used by step 15).
func (c *Ctx) urlSources() []string {
	return []string{
		c.F.WaybackOut,
		c.F.GauOut,
		c.F.KatanaOut,
		c.F.GospiderOut,
		c.F.JSEndpointsOut,
		c.F.X8URLsOut,
		c.F.FfufDiscoveredURLs,
		c.F.UncoverURLsOut,
	}
}

func (c *Ctx) metadataCollectorOptions() metadata.CollectorOptions {
	opts := metadata.CollectorOptions{
		Proxy:     c.Proxy,
		AllowHost: c.hostInScope,
		Cookie:    c.CustomCookie,
	}
	if c.CustomToken != "" {
		opts.Headers = append(opts.Headers, "Authorization: Bearer "+c.CustomToken)
	}
	opts.Headers = append(opts.Headers, c.CustomHeaders...)
	if c.Tb != nil && c.Tb.RateLimits != nil && c.Tb.RateLimits.GlobalRPS > 0 {
		opts.GlobalRPS = c.Tb.RateLimits.GlobalRPS
	} else if c.Cfg != nil && c.Cfg.RateLimits.GlobalRPS > 0 {
		opts.GlobalRPS = c.Cfg.RateLimits.GlobalRPS
	}
	return opts
}

// ─────────────────────────────────────────────────────────────
// Run — main entry point (called by cli/wildcard.go)
// ─────────────────────────────────────────────────────────────

// Run executes the full Wildcard Reconnaissance Workflow.
// It returns a non-nil error only for fatal pre-scan failures;
// individual step failures are logged and do not abort the run.
func Run(cfg RunConfig) error {
	startTime := time.Now()
	cfg.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cfg.Domain), "."))

	// ── Context & signal plumbing ────────────────────────────
	goCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	skipChan := startSkipListener(goCtx)

	orchestrate.HandleSignals(goCtx, cancel)

	// Compile scope before touching DB/state so malformed scope config never
	// creates an orphaned scan record.
	var compiledScope *scope.Scope
	if cfg.Cfg != nil {
		var sErr error
		compiledScope, sErr = scope.New(&cfg.Cfg.Scope)
		if sErr != nil {
			return fmt.Errorf("failed to compile scope rules: %w (fix the scope patterns in config.yaml)", sErr)
		}
	}

	// ── Database record & scan state ─────────────────────────
	configJSON := marshalRunConfig(cfg)

	stateMgr := scan.NewManager(paths.StateDir())
	scanID, scanState, err := initScanRecord(&cfg, stateMgr, configJSON)
	if err != nil {
		return err
	}

	// ── Ensure output subdirectories exist ───────────────────
	if err := ensureResultSubdirs(cfg.ResultDir); err != nil {
		if scanID > 0 {
			_ = database.UpdateScanStatus(scanID, database.StatusFailed)
		}
		return err
	}

	// ── File logging ──────────────────────────────────────
	// logFilePath is declared here so it outlives the if-block and can be
	// stored on Ctx for display in next-steps at scan end.
	var logFilePath string
	if cfg.SaveLog {
		timestamp := startTime.Format("20060102_150405")
		logFileName := fmt.Sprintf("%s_%d_%s.log", cfg.Domain, scanID, timestamp)
		logFilePath = filepath.Join(paths.LogsDir(), logFileName)
		if err := logger.InitFileLog(logFilePath); err != nil {
			logger.Warning("Could not open log file: %v", err)
			logFilePath = "" // clear so Ctx doesn't show a broken path
		} else {
			logger.WriteLogHeader(cfg.Domain, scanID, logFilePath)
			logger.Info("Scan log: %s", logFilePath)
			defer logger.CloseFileLog()
		}
	}

	// ── Scan header & state UI ──────────────────────────────
	logger.ScanHeader("Wildcard", cfg.Domain, scanID)
	logger.InitScanUI(len(scan.WildcardSteps))

	// ── Runner, ToolBox & Notifier ──────────────────────────
	infra := orchestrate.NewInfra(cfg.Mode, cfg.Verbose, cfg.Cfg)

	var authHeaders []string
	if cfg.CustomToken != "" {
		authHeaders = append(authHeaders, "Authorization: Bearer "+cfg.CustomToken)
	}
	authHeaders = append(authHeaders, cfg.CustomHeaders...)
	infra.ToolBox.WithCustomAuth(cfg.CustomCookie, authHeaders)
	infra.ToolBox.WithResultDir(cfg.ResultDir)

	// ── Build shared Ctx ─────────────────────────────────────
	c := &Ctx{
		RunConfig:          cfg,
		GoCtx:              goCtx,
		Cancel:             cancel,
		SkipChan:           skipChan,
		ScanID:             scanID,
		StartTime:          startTime,
		Tb:                 infra.ToolBox,
		StateMgr:           stateMgr,
		State:              scanState,
		Notifier:           infra.Notifier,
		F:                  newFiles(cfg.ResultDir),
		NotifyStepComplete: cfg.Cfg != nil && cfg.Cfg.Notifications.StepComplete,
		LogFilePath:        logFilePath,
	}

	// Wire proxy from config
	if cfg.Cfg != nil && cfg.Cfg.General.Proxy != "" {
		c.Proxy = cfg.Cfg.General.Proxy
	}

	if err := c.SetupResolvers(); err != nil {
		logger.Warning("SetupResolvers failed: %v", err)
	}

	// Wire notification logging (FileDebug no-ops if --log is inactive)
	if c.Notifier != nil {
		c.Notifier.LogFunc = logger.FileDebug
		c.Notifier.Done = goCtx.Done()
	}

	logger.Info("Press 's' at any time to skip the current tool")
	logger.Info("Mode: %s", cfg.Mode)

	// Wire pre-compiled scope into Ctx.
	if compiledScope != nil {
		c.ScopeFilter = compiledScope
		if summary := compiledScope.Summary(); summary != "All domains in scope" {
			logger.Info("Scope: %s", summary)
		}
	}

	if runStepPhases(c) {
		finalizeScan(c, database.StatusCancelled)
		return nil
	}

	finalizeScan(c, database.StatusCompleted)
	return nil
}

func ensureResultSubdirs(resultDir string) error {
	if err := os.MkdirAll(filepath.Join(resultDir, "intermediate_files"), 0755); err != nil {
		return fmt.Errorf("cannot create intermediate_files dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(resultDir, "final_files"), 0755); err != nil {
		return fmt.Errorf("cannot create final_files dir: %w", err)
	}
	return nil
}

// startSkipListener reads 's'/'S' keypresses from stdin and feeds them into
// the returned skip channel. A dedicated reader goroutine feeds bytes into a
// channel so the dispatcher goroutine can exit promptly on context
// cancellation (os.Stdin.Read is blocking and cannot be interrupted directly).
func startSkipListener(goCtx context.Context) chan struct{} {
	skipChan := make(chan struct{}, 1)
	stdinCh := make(chan byte, 1)
	go func() {
		buf := make([]byte, 1)
		for {
			n, err := os.Stdin.Read(buf)
			if err != nil || n == 0 {
				close(stdinCh)
				return
			}
			// Never block on the send once the dispatcher has exited —
			// otherwise this goroutine leaks for the rest of the process.
			select {
			case stdinCh <- buf[0]:
			case <-goCtx.Done():
				return
			}
		}
	}()
	go func() {
		for {
			select {
			case <-goCtx.Done():
				return
			case b, ok := <-stdinCh:
				if !ok {
					return
				}
				if b == 's' || b == 'S' {
					select {
					case skipChan <- struct{}{}:
						// "Skip requested" is logged by runWithSkip when it receives
						// the signal, ensuring correct message ordering.
					default:
						// already a skip pending; ignore
					}
				}
			}
		}
	}()
	return skipChan
}

// marshalRunConfig serialises the run options that are persisted with the
// scan state for resume-time diffing.
func marshalRunConfig(cfg RunConfig) []byte {
	proxy := ""
	rateLimit := 0
	if cfg.Cfg != nil {
		proxy = cfg.Cfg.General.Proxy
		rateLimit = cfg.Cfg.RateLimits.GlobalRPS
	}
	configJSON, _ := json.Marshal(map[string]any{
		"skip_amass":       cfg.SkipAmass,
		"skip_nuclei":      cfg.SkipNuclei,
		"skip_naabu":       cfg.SkipNaabu,
		"skip_crawl":       cfg.SkipCrawl,
		"skip_takeovers":   cfg.SkipTakeovers,
		"skip_dalfox":      cfg.SkipDalfox,
		"skip_uncover":     cfg.SkipUncover,
		"skip_tlsx":        cfg.SkipTlsx,
		"skip_x8":          cfg.SkipX8,
		"skip_shuffledns":  cfg.SkipShuffleDNS,
		"skip_fingerprint": cfg.SkipFingerprint,
		"skip_js":          cfg.SkipJS,
		"wordlist":         cfg.WordlistPath,
		"dns_wordlist":     cfg.DNSWordlistPath,
		"resolvers":        cfg.ResolversPath,
		"github":           cfg.GitHubToken != "",
		"auto_proxy":       cfg.AutoProxy,
		"proxy":            proxy,
		"rate_limit":       rateLimit,
		"save_log":         cfg.SaveLog,
		"generate_report":  cfg.GenerateReport,
		// Auth material is persisted as presence flags only — never store
		// cookie/token values in the on-disk scan state.
		"custom_cookie":  cfg.CustomCookie != "",
		"custom_headers": len(cfg.CustomHeaders) > 0,
		"custom_token":   cfg.CustomToken != "",
	})
	return configJSON
}

// initScanRecord either loads and validates the persisted state of a resumed
// scan or creates a fresh scan record plus state. On resume it may adopt the
// persisted result directory by mutating cfg.
func initScanRecord(cfg *RunConfig, stateMgr *scan.Manager, configJSON []byte) (int64, *scan.State, error) {
	if cfg.ResumeScanID > 0 {
		return resumeScanRecord(cfg, stateMgr)
	}

	var scanID int64
	dbScan, err := database.CreateScan(cfg.Domain, "wildcard", cfg.ResultDir, string(configJSON))
	if err != nil {
		// Without a scan record nothing can be persisted (subdomains, URLs,
		// vulns, ROI) and resume is impossible — fail fast instead of
		// silently running a scan whose results are discarded.
		return 0, nil, fmt.Errorf("failed to create scan record: %w", err)
	}
	scanID = dbScan.ID

	scanState, errState := stateMgr.CreateState(scanID, cfg.Domain, "wildcard", cfg.ResultDir, len(scan.WildcardSteps), configJSON)
	if errState != nil {
		if scanID > 0 {
			_ = database.UpdateScanStatus(scanID, database.StatusFailed)
		}
		return 0, nil, fmt.Errorf("cannot create scan state: %w", errState)
	}
	return scanID, scanState, nil
}

// resumeScanRecord loads the persisted state of a resumed scan and validates
// it against the requested target and configuration.
func resumeScanRecord(cfg *RunConfig, stateMgr *scan.Manager) (int64, *scan.State, error) {
	scanID := cfg.ResumeScanID
	scanState, err := stateMgr.LoadState(scanID)
	if err != nil {
		return 0, nil, fmt.Errorf("cannot resume scan #%d: %w", scanID, err)
	}

	if scanState.Type != "" && scanState.Type != "wildcard" {
		return 0, nil, fmt.Errorf("scan type mismatch for resumed scan #%d: state type is %q, expected \"wildcard\"", scanID, scanState.Type)
	}
	if scanState.TotalSteps <= 0 {
		return 0, nil, fmt.Errorf("cannot resume scan #%d: invalid state (total_steps=%d)", scanID, scanState.TotalSteps)
	}

	// Validate target match (case- and trailing-dot-insensitive)
	stateTarget := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(scanState.Target), "."))
	if stateTarget != cfg.Domain {
		return 0, nil, fmt.Errorf("target mismatch for resumed scan #%d: state target is %q, but requested target is %q", scanID, scanState.Target, cfg.Domain)
	}

	// Adopt state result directory, or allocate one if both are empty.
	if scanState.ResultDir != "" && scanState.ResultDir != cfg.ResultDir {
		if cfg.ResultDir != "" {
			logger.Warning("Result directory mismatch for resumed scan #%d: state directory is %q, but current configuration is %q. Adopting state result directory %q.",
				scanID, scanState.ResultDir, cfg.ResultDir, scanState.ResultDir)
		}
		cfg.ResultDir = scanState.ResultDir
	} else if cfg.ResultDir == "" {
		cfg.ResultDir = filepath.Join(paths.ScansDir(), fmt.Sprintf("%s_%s", cfg.Domain, time.Now().Format("20060102_150405")))
	}

	applyPersistedRunConfig(scanState, cfg)
	warnResumeConfigDiffs(scanState, cfg)
	if err := database.UpdateScanStatus(scanID, database.StatusRunning); err != nil {
		logger.Warning("Failed to update resumed scan #%d status: %v", scanID, err)
	}

	logger.Info("Resuming scan #%d (%.1f%% complete, %d/%d steps done)",
		scanID, scanState.Progress(), len(scanState.CompletedSteps), scanState.TotalSteps)
	return scanID, scanState, nil
}

func applyPersistedRunConfig(scanState *scan.State, cfg *RunConfig) {
	if scanState == nil || cfg == nil || cfg.ExplicitFlags == nil || len(scanState.Config) == 0 {
		return
	}
	var persistedMap map[string]any
	if err := json.Unmarshal(scanState.Config, &persistedMap); err != nil || persistedMap == nil {
		return
	}
	restoreBool := func(stateKey, cliFlag string, dst *bool) {
		if cfg.ExplicitFlags[cliFlag] {
			return
		}
		if v, ok := persistedMap[stateKey].(bool); ok {
			*dst = v
		}
	}
	restoreString := func(stateKey, cliFlag string, dst *string) {
		if cfg.ExplicitFlags[cliFlag] {
			return
		}
		if v, ok := persistedMap[stateKey].(string); ok {
			*dst = v
		}
	}

	restoreBool("skip_amass", "skip-amass", &cfg.SkipAmass)
	restoreBool("skip_nuclei", "skip-nuclei", &cfg.SkipNuclei)
	restoreBool("skip_naabu", "skip-naabu", &cfg.SkipNaabu)
	restoreBool("skip_crawl", "skip-crawl", &cfg.SkipCrawl)
	restoreBool("skip_takeovers", "skip-takeovers", &cfg.SkipTakeovers)
	restoreBool("skip_dalfox", "skip-dalfox", &cfg.SkipDalfox)
	restoreBool("skip_uncover", "skip-uncover", &cfg.SkipUncover)
	restoreBool("skip_tlsx", "skip-tlsx", &cfg.SkipTlsx)
	restoreBool("skip_x8", "skip-x8", &cfg.SkipX8)
	restoreBool("skip_shuffledns", "skip-shuffledns", &cfg.SkipShuffleDNS)
	restoreBool("skip_fingerprint", "skip-fingerprint", &cfg.SkipFingerprint)
	restoreBool("skip_js", "skip-js", &cfg.SkipJS)
	restoreBool("auto_proxy", "auto-proxy", &cfg.AutoProxy)
	restoreBool("save_log", "log", &cfg.SaveLog)
	restoreBool("generate_report", "report", &cfg.GenerateReport)

	restoreString("wordlist", "wordlist", &cfg.WordlistPath)
	restoreString("dns_wordlist", "dns-wordlist", &cfg.DNSWordlistPath)
	restoreString("resolvers", "resolvers", &cfg.ResolversPath)

	if cfg.Cfg != nil {
		cfgCopy := *cfg.Cfg
		changed := false
		if !cfg.ExplicitFlags["proxy"] {
			if v, ok := persistedMap["proxy"].(string); ok && v != "" {
				cfgCopy.General.Proxy = v
				changed = true
			}
		}
		if !cfg.ExplicitFlags["rate-limit"] {
			if v, ok := persistedMap["rate_limit"].(float64); ok && int(v) > 0 {
				cfgCopy.RateLimits.GlobalRPS = int(v)
				changed = true
			}
		}
		if changed {
			cfg.Cfg = &cfgCopy
		}
	}
}

// warnResumeConfigDiffs compares the persisted run config against the current
// CLI flags and logs a warning for every divergence.
func warnResumeConfigDiffs(scanState *scan.State, cfg *RunConfig) {
	var persistedMap map[string]any
	if err := json.Unmarshal(scanState.Config, &persistedMap); err != nil || persistedMap == nil {
		return
	}

	checkBoolDiff := func(key string, current bool) {
		if val, ok := persistedMap[key].(bool); ok && val != current {
			logger.Warning("Config change detected for option %s: persisted value is %t, current is %t. Completed steps remain skipped per saved state.", key, val, current)
		}
	}
	checkBoolDiff("skip_amass", cfg.SkipAmass)
	checkBoolDiff("skip_nuclei", cfg.SkipNuclei)
	checkBoolDiff("skip_naabu", cfg.SkipNaabu)
	checkBoolDiff("skip_crawl", cfg.SkipCrawl)
	checkBoolDiff("skip_takeovers", cfg.SkipTakeovers)
	checkBoolDiff("skip_dalfox", cfg.SkipDalfox)
	checkBoolDiff("skip_uncover", cfg.SkipUncover)
	checkBoolDiff("skip_tlsx", cfg.SkipTlsx)
	checkBoolDiff("skip_x8", cfg.SkipX8)
	checkBoolDiff("skip_shuffledns", cfg.SkipShuffleDNS)
	checkBoolDiff("skip_fingerprint", cfg.SkipFingerprint)
	checkBoolDiff("skip_js", cfg.SkipJS)
	checkBoolDiff("auto_proxy", cfg.AutoProxy)
	checkBoolDiff("save_log", cfg.SaveLog)
	// Auth options are persisted as presence flags (see marshalRunConfig).
	checkBoolDiff("custom_cookie", cfg.CustomCookie != "")
	checkBoolDiff("custom_headers", len(cfg.CustomHeaders) > 0)
	checkBoolDiff("custom_token", cfg.CustomToken != "")

	checkStringDiff := func(key string, current string) {
		if val, ok := persistedMap[key].(string); ok && val != current {
			logger.Warning("Config change detected for option %s: persisted value is %q, current is %q.", key, val, current)
		}
	}
	checkStringDiff("wordlist", cfg.WordlistPath)
	checkStringDiff("dns_wordlist", cfg.DNSWordlistPath)
	checkStringDiff("resolvers", cfg.ResolversPath)

	curProxy := ""
	curRateLimit := 0
	if cfg.Cfg != nil {
		curProxy = cfg.Cfg.General.Proxy
		curRateLimit = cfg.Cfg.RateLimits.GlobalRPS
	}
	checkStringDiff("proxy", curProxy)
	if val, ok := persistedMap["rate_limit"].(float64); ok && int(val) != curRateLimit {
		logger.Warning("Config change detected for option rate_limit: persisted value is %d, current is %d.", int(val), curRateLimit)
	}
}

// stepEntry pairs a scan step name with its phase label and implementation.
type stepEntry struct {
	name  string
	phase string
	fn    flowkit.StepFunc[Ctx]
}

// wildcardStepRegistry returns the ordered step list for the wildcard
// workflow. Each entry maps a scan.WildcardSteps name to its implementation.
// Order must match scan.WildcardSteps (the source of truth for step names,
// descriptions, and resume/progress tracking).
func wildcardStepRegistry() []stepEntry {
	return []stepEntry{
		// Phase 0 — Proxy Scraping (Step 1)
		{"proxy_scraping", "Proxy Scraping", stepProxyScraping},

		// Phase 1 — Asset Discovery (Steps 2–5)
		{"passive_enum", "Asset Discovery", stepPassiveEnum},
		{"active_enum", "Asset Discovery", stepActiveEnum},
		{"github_recon", "Asset Discovery", stepGitHubRecon},
		{"search_engine_recon", "Asset Discovery", stepSearchEngineRecon},

		// Phase 2 — Validation & Probing (Steps 6–10)
		{"dns_resolution", "Validation & Probing", stepDNSConsolidation},
		{"dns_bruteforce", "Validation & Probing", stepDNSBruteforce},
		{"port_scanning", "Validation & Probing", stepPortScanning},
		{"http_probing", "Validation & Probing", stepHTTPProbing},
		{"tls_analysis", "Validation & Probing", stepTLSAnalysis},

		// Phase 3 — Content Discovery (Steps 11–16)
		{"url_discovery", "Content Discovery", stepURLDiscovery},
		{"web_crawling", "Content Discovery", stepWebCrawling},
		{"dir_fuzzing", "Content Discovery", stepDirFuzzing},
		{"js_deep_analysis", "Content Discovery", stepJSDeepAnalysis},
		{"param_discovery", "Content Discovery", stepParamDiscovery},
		{"url_consolidation", "Content Discovery", stepURLConsolidation},

		// Phase 4 — Vulnerability Scanning (Steps 17–20)
		{"takeover_detection", "Vulnerability Scanning", stepTakeoverDetection},
		{"vuln_scanning", "Vulnerability Scanning", stepVulnScanningInfra},
		{"vuln_scanning_urls", "Vulnerability Scanning", stepVulnScanningURLs},
		{"xss_scanning", "Vulnerability Scanning", stepXSSScanning},

		// Phase 5 — Fingerprinting (Step 21)
		{"tech_waf_fingerprinting", "Fingerprinting", stepFingerprinting},
	}
}

// runStepPhases executes every registered step in order, emitting phase
// banners when the phase changes, and returns true when the scan was
// cancelled.
func runStepPhases(c *Ctx) bool {
	steps := wildcardStepRegistry()
	phaseNum := -1
	lastPhase := ""
	var phaseStart time.Time
	for i, step := range steps {
		if step.phase != lastPhase {
			// Elapsed time for the phase that just ended. The very first
			// banner has no predecessor, so its elapsed stays zero and is
			// omitted by PhaseBanner.
			var elapsed time.Duration
			if phaseNum >= 0 {
				elapsed = time.Since(phaseStart)
			}
			lastPhase = step.phase
			phaseNum++
			phaseStart = time.Now()

			// Step-number range covered by this phase (1-based indices).
			first := i + 1
			last := first
			for j := i + 1; j < len(steps); j++ {
				if steps[j].phase != step.phase {
					break
				}
				last = j + 1
			}
			logger.PhaseBanner(phaseNum, step.phase, stepRangeLabel(first, last), elapsed)
		}
		if executeStep(c, step.name, step.fn) {
			return true
		}
	}
	return false
}

// stepRangeLabel formats an inclusive step-number range for phase banners,
// e.g. "Steps 2–5", collapsing to "Step 21" for single-step phases.
func stepRangeLabel(first, last int) string {
	if first == last {
		return fmt.Sprintf("Step %d", first)
	}
	return fmt.Sprintf("Steps %d–%d", first, last)
}

func executeStep(c *Ctx, stepName string, fn flowkit.StepFunc[Ctx]) bool {
	alreadyCompleted := c.State != nil && c.State.IsStepCompleted(stepName)
	if !alreadyCompleted && stepName != "proxy_scraping" {
		c.ensureFreshProxy()
	}
	if c.stepFailedThisRun != nil {
		delete(c.stepFailedThisRun, stepName)
	}
	// Wildcard steps maintain their own resume-aware state marking, so
	// flowkit.ExecuteStep is called with a nil state (run-only contract).
	res := flowkit.ExecuteStep(c, stepName, fn, nil, nil)
	cancelled := res.Cancelled
	if !alreadyCompleted && c.State != nil {
		if c.State.IsStepCompleted(stepName) {
			notifyStepCompletion(c, stepName, false)
		} else if c.State.IsStepFailed(stepName) {
			notifyStepCompletion(c, stepName, true)
		}
	}
	return cancelled
}

func notifyStepCompletion(c *Ctx, stepName string, failed bool) {
	if c.Notifier == nil || !c.NotifyStepComplete {
		return
	}

	stepNumber := 0
	stepDescription := stepName
	for i, step := range scan.WildcardSteps {
		if step.Name == stepName {
			stepNumber = i + 1
			stepDescription = step.Description
			break
		}
	}

	// For proxy_scraping, enrich the description with both counts so all
	// notification backends (Discord, Slack, Telegram) show the full picture.
	if stepName == "proxy_scraping" && c.ProxyTotalScraped > 0 {
		stepDescription = fmt.Sprintf("%s — %d scraped, %d passed WAF check",
			stepDescription, c.ProxyTotalScraped, c.ProxyTotalValid)
	}

	if err := c.Notifier.SendStepComplete(notify.StepComplete{
		Target:          c.Domain,
		ScanID:          c.ScanID,
		ScanType:        "wildcard",
		StepName:        stepName,
		StepDescription: stepDescription,
		StepNumber:      stepNumber,
		TotalSteps:      len(scan.WildcardSteps),
		Duration:        time.Since(c.StartTime),
		FindingsCount:   countFindingsForStep(c, stepName),
		Failed:          failed,
		Timestamp:       time.Now(),
	}); err != nil {
		logger.Warning("Failed to send step completion notification: %v", err)
	}
}

func countFindingsForStep(c *Ctx, stepName string) int {
	switch stepName {
	case "proxy_scraping":
		return c.ProxyTotalValid // WAF-passed proxies ready for rotation
	case "dns_resolution":
		if cnt, err := utils.CountUniqueDNSxHosts(c.F.DnsxOut); err == nil {
			return cnt
		}
		return 0
	case "dir_fuzzing":
		return c.FfufTotalFindings // Uses properly parsed JSON array count, not lines
	case "js_subdomain_discovery":
		return 0 // deprecated step — kept for resume compat
	}
	if files, ok := c.stepFindingFiles()[stepName]; ok {
		return countFindingLines(files...)
	}
	return 0
}

// countFindingLines sums line counts across files, ignoring read errors.
func countFindingLines(files ...string) int {
	total := 0
	for _, file := range files {
		if cnt, err := utils.CountFileLines(file); err == nil {
			total += cnt
		}
	}
	return total
}

// stepFindingFiles maps step names to the output files whose line counts
// represent that step's findings.
func (c *Ctx) stepFindingFiles() map[string][]string {
	return map[string][]string{
		"passive_enum": {c.F.SubfinderOut, c.F.AssetfinderOut, c.F.Sublist3rOut},
		// Rather than raw lists, the best representation of this step is often the raw results concatenated.
		// Subdomains are consolidated later, but we can count the underlying outputs.
		"active_enum":             {c.F.AmassOut},
		"github_recon":            {c.F.GithubSubsOut},
		"search_engine_recon":     {c.F.UncoverHostsOut},
		"dns_bruteforce":          {c.F.ShufflednsOut},
		"http_probing":            {c.F.HttpxLiveHosts},
		"tls_analysis":            {c.F.TlsxOut},
		"port_scanning":           {c.F.NaabuOut},
		"url_discovery":           {c.F.WaybackOut, c.F.GauOut},
		"web_crawling":            {c.F.KatanaOut, c.F.GospiderOut},
		"js_deep_analysis":        {c.F.JSEndpointsOut, c.F.JSSecretsOut},
		"param_discovery":         {c.F.X8URLsOut},
		"url_consolidation":       {c.F.AllURLsLive},
		"vuln_scanning":           {c.F.NucleiOut, c.F.NucleiMisconfigOut},
		"vuln_scanning_urls":      {c.F.NucleiDASTOut},
		"takeover_detection":      {c.F.SubjackOut},
		"xss_scanning":            {c.F.DalfoxOut},
		"tech_waf_fingerprinting": {c.F.NucleiWafOut},
	}
}

// totalVulnCount sums all severity counts in the vulnerability map.
func totalVulnCount(vulns map[string]int) int {
	total := 0
	for _, count := range vulns {
		total += count
	}
	return total
}

// ─────────────────────────────────────────────────────────────
// finalizeScan — persist summary, export, notify, report
// ─────────────────────────────────────────────────────────────

func finalizeScan(c *Ctx, status string) {
	duration := time.Since(c.StartTime)

	// Kill mubeng rotating proxy if running
	if c.Rotator != nil {
		c.Rotator.Stop()
		logger.Info("Rotating proxy server stopped")
	}
	if c.ScanID > 0 {
		if err := database.UpdateScanStatus(c.ScanID, status); err != nil {
			logger.Warning("Failed to update scan status: %v", err)
		}
	}

	// Clean up state file for completed scans
	if status == database.StatusCompleted && c.StateMgr != nil && c.State != nil {
		_ = c.StateMgr.DeleteState(c.State.ScanID)
	}

	stats := finalizeScanStats(c, duration)

	if c.ScanID > 0 {
		logger.ScanSummary(status, c.Domain, c.ScanID, duration, stats)
		logger.Success("Results saved in: %s", c.ResultDir)

		// Export results into final_files/
		exportFinalResults(c, status)

		// Generate report
		generateFinalReport(c, status)
	}

	printNextStepHints(c)
}

// finalizeScanStats builds the summary stat rows from DB stats and sends the
// scan-complete notification.
func finalizeScanStats(c *Ctx, duration time.Duration) []logger.Stat {
	stats := make([]logger.Stat, 0, 8)
	if c.ScanID <= 0 {
		return stats
	}
	dbStats, err := database.GetScanStats(c.ScanID)
	if err != nil {
		return stats
	}
	stats = append(stats,
		logger.Stat{Label: "Subdomains", Value: fmt.Sprintf("%d (Live: %d)", dbStats.TotalSubdomains, dbStats.LiveSubdomains)},
		logger.Stat{Label: "Open Ports", Value: fmt.Sprintf("%d", dbStats.TotalPorts)},
		logger.Stat{Label: "URLs", Value: fmt.Sprintf("%d", dbStats.TotalURLs)},
		logger.Stat{Label: "Endpoints", Value: fmt.Sprintf("%d", dbStats.TotalEndpoints)},
	)
	// Canonical severity order first, then any non-standard ones.
	printed := make(map[string]bool, len(dbStats.Vulnerabilities))
	for _, sev := range utils.SeverityOrder() {
		if count, ok := dbStats.Vulnerabilities[sev]; ok {
			stats = append(stats, logger.Stat{Label: "Vuln (" + sev + ")", Value: fmt.Sprintf("%d", count)})
			printed[sev] = true
		}
	}
	for sev, count := range dbStats.Vulnerabilities {
		if printed[sev] {
			continue
		}
		label := sev
		if label == "" {
			label = "unknown"
		}
		stats = append(stats, logger.Stat{Label: "Vuln (" + label + ")", Value: fmt.Sprintf("%d", count)})
	}

	if c.Notifier != nil {
		if err := c.Notifier.SendScanComplete(notify.ScanComplete{
			Target:   c.Domain,
			ScanID:   c.ScanID,
			Duration: duration,
			Stats: map[string]int{
				"subdomains": dbStats.TotalSubdomains,
				"ports":      dbStats.TotalPorts,
				"vulns":      totalVulnCount(dbStats.Vulnerabilities),
			},
		}); err != nil {
			logger.Warning("Failed to send scan complete notification: %v", err)
		}
	}
	return stats
}

// exportFinalResults exports scan results and summary into final_files/.
func exportFinalResults(c *Ctx, status string) {
	if status != database.StatusCompleted && status != database.StatusCancelled {
		return
	}
	finalDir := filepath.Join(c.ResultDir, "final_files")
	logger.Print("\n")
	logger.Info("Exporting results to final_files/...")
	if err := ingest.ExportResults(c.ScanID, finalDir); err != nil {
		logger.Warning("Failed to export some results: %v", err)
	} else {
		logger.Success("Results exported to final_files/")
	}
	if err := ingest.ExportSummary(c.ScanID, finalDir, c.Domain); err != nil {
		logger.Warning("Failed to create summary: %v", err)
	}
}

// generateFinalReport renders and saves the markdown report.
func generateFinalReport(c *Ctx, status string) {
	if !c.GenerateReport || status != database.StatusCompleted {
		return
	}
	logger.Print("\n")
	logger.Info("Generating report...")
	reportPath := filepath.Join(paths.ReportsDir(), fmt.Sprintf("scan_%d.md", c.ScanID))
	if _, err := report.ExportScan(context.Background(), c.ScanID, report.FormatMarkdown, reportPath); err != nil {
		logger.Warning("Failed to generate report: %v", err)
		return
	}
	logger.Success("Report saved: %s", reportPath)

	localReportPath := filepath.Join(c.ResultDir, "REPORT.md")
	if _, err := report.ExportScan(context.Background(), c.ScanID, report.FormatMarkdown, localReportPath); err == nil {
		logger.Success("Report also saved: %s", localReportPath)
	}
}

// printNextStepHints shows follow-up commands for the finished scan.
func printNextStepHints(c *Ctx) {
	if c.ScanID <= 0 {
		return
	}
	hints := []string{
		fmt.Sprintf("argus scans show %d       # View scan details", c.ScanID),
		fmt.Sprintf("argus query vulns %d      # List vulnerabilities", c.ScanID),
		fmt.Sprintf("argus report generate %d  # Generate full report", c.ScanID),
	}
	if c.LogFilePath != "" {
		hints = append([]string{fmt.Sprintf("cat %s  # full scan log", c.LogFilePath)}, hints...)
	}
	logger.NextSteps(hints)
}

// SetupResolvers ensures that a valid resolvers file exists.
// If c.ResolversPath is empty, it writes a default set of public DNS resolvers
// directly to the scan's intermediate directory and sets c.ResolversPath to that file.
func (c *Ctx) SetupResolvers() error {
	// An explicitly provided resolvers file that doesn't exist would be
	// passed silently to dnsx/CNAME-refresh; fall back to defaults instead
	// so every DNS-dependent step gets a usable resolver list.
	if c.ResolversPath != "" && !utils.FileExists(c.ResolversPath) {
		logger.Warning("Provided resolvers file not found: %s — falling back to default public resolvers", c.ResolversPath)
		c.ResolversPath = ""
	}
	if c.ResolversPath == "" {
		destPath := filepath.Join(filepath.Dir(c.F.ConsolidatedSubs), "resolvers.txt")
		if !utils.FileExists(destPath) {
			defaultResolvers := "1.1.1.1\n1.0.0.1\n8.8.8.8\n8.8.4.4\n9.9.9.9\n149.112.112.112\n"
			_ = os.MkdirAll(filepath.Dir(destPath), 0755)
			if err := os.WriteFile(destPath, []byte(defaultResolvers), 0644); err != nil {
				logger.Warning("Failed to create default resolvers file: %v", err)
				return err
			}
			logger.FileDebug("Created default resolvers file at: %s", destPath)
		}
		c.ResolversPath = destPath
	}
	return nil
}
