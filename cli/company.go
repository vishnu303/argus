// Package cli – Company command
//
// This file is intentionally thin. It only contains the cobra command
// definition, flag wiring, and a single call into pkg/company_flow.Run().
// All scan logic lives in the company_flow package.
package cli

import (
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	cf "github.com/vishnu303/argus/pkg/company_flow"
	"github.com/vishnu303/argus/pkg/logger"
	wf "github.com/vishnu303/argus/pkg/wildcard_flow"
)

// ─────────────────────────────────────────────────────────────
// CLI flags (package-level for cobra binding)
// ─────────────────────────────────────────────────────────────

var (
	targetCompany    string
	skipCloudEnum    bool
	skipMetabigor    bool
	skipAmassIntel   bool
	companyProxy     string
	companyRateLimit int
	cascadeWildcard  bool
)

// ─────────────────────────────────────────────────────────────
// Cobra command
// ─────────────────────────────────────────────────────────────

var companyCmd = &cobra.Command{
	Use:   "company",
	Short: "Run the Company Reconnaissance Workflow",
	Long: `
Runs a full organization discovery workflow:
  1. ASN & Network Range Discovery (Metabigor) [Optional, --skip-metabigor]
  2. Root Domain Discovery (Amass Intel) [Optional, --skip-amass-intel]
  3. Cloud Enumeration (Cloud Enum) [Optional, --skip-cloud-enum]

Pass --wildcard to automatically launch wildcard recon on discovered root domains.
All results are stored in the database for querying and reporting.
`,
	Run: runCompany,
}

func init() {
	companyCmd.Flags().StringVarP(&targetCompany, "name", "n", "", "Target Company Name (required)")
	companyCmd.Flags().BoolVar(&skipMetabigor, "skip-metabigor", false, "Skip Metabigor ASN discovery")
	companyCmd.Flags().BoolVar(&skipAmassIntel, "skip-amass-intel", false, "Skip Amass Intel root domain discovery")
	companyCmd.Flags().BoolVar(&skipCloudEnum, "skip-cloud-enum", false, "Skip Cloud Enum cloud enumeration")
	companyCmd.Flags().StringVar(&companyProxy, "proxy", "", "Proxy URL for target-facing tools (e.g., socks5://127.0.0.1:9050)")
	companyCmd.Flags().IntVar(&companyRateLimit, "rate-limit", 0, "Global rate limit (requests/sec) for all tools (0 = per-tool defaults)")
	companyCmd.Flags().BoolVar(&saveLog, "log", false, "Save scan output to ~/.argus/logs/ (plain text, ANSI stripped)")
	companyCmd.Flags().BoolVar(&cascadeWildcard, "wildcard", false, "Automatically run wildcard recon on discovered root domains")
	companyCmd.PostRun = func(cmd *cobra.Command, args []string) { resetCompanyFlags() }
	_ = companyCmd.MarkFlagRequired("name")
	rootCmd.AddCommand(companyCmd)
}

func resetCompanyFlags() {
	targetCompany = ""
	skipCloudEnum = false
	skipMetabigor = false
	skipAmassIntel = false
	companyProxy = ""
	companyRateLimit = 0
	saveLog = false
	cascadeWildcard = false
}

// ─────────────────────────────────────────────────────────────
// runCompany — cobra handler
// ─────────────────────────────────────────────────────────────

func runCompany(cmd *cobra.Command, args []string) {
	if strings.TrimSpace(targetCompany) == "" {
		logger.Error("Company name cannot be empty")
		return
	}

	// Sanitize target to prevent path traversal and filesystem issues
	safe := sanitizeTarget(targetCompany)
	if safe == "" {
		logger.Error("Company name is invalid after sanitization")
		return
	}

	resultDir, err := CreateOutputDir(safe)
	if err != nil {
		logger.Error("Error creating output dir: %v", err)
		return
	}

	overrideConfigOverrides(companyProxy, companyRateLimit)

	domains, err := cf.RunWithDomains(cf.RunConfig{
		Company:        safe,
		ResultDir:      resultDir,
		Mode:           Mode,
		Verbose:        Verbose,
		Cfg:            Cfg,
		SkipMetabigor:  skipMetabigor,
		SkipAmassIntel: skipAmassIntel,
		SkipCloudEnum:  skipCloudEnum,
		SaveLog:        saveLog,
	})
	if err != nil {
		logger.Error("Company scan failed: %v", err)
		return
	}

	if cascadeWildcard {
		cascadeCompanyDomains(domains)
	}
}

func cascadeCompanyDomains(domains []string) {
	if len(domains) == 0 {
		logger.Info("No valid root domains discovered to cascade into wildcard scans")
		return
	}
	logger.Info("Cascading %d discovered root domain(s) into wildcard recon...", len(domains))

	var token, wl, dnsWl, resolvers string
	if Cfg != nil {
		token = Cfg.GetAPIKey("github")
		wl = Cfg.General.Wordlists.Directories
		dnsWl = Cfg.General.Wordlists.Subdomains
		resolvers = Cfg.General.ResolversFile
	}

	for _, domain := range domains {
		domainDir, err := CreateOutputDir(domain)
		if err != nil {
			logger.Error("Skipping cascade for %s — error creating output dir: %v", domain, err)
			continue
		}
		if err := wf.Run(wf.RunConfig{
			Domain:          domain,
			ResultDir:       domainDir,
			Mode:            Mode,
			Verbose:         Verbose,
			Cfg:             Cfg,
			WordlistPath:    wl,
			DNSWordlistPath: dnsWl,
			ResolversPath:   resolvers,
			GitHubToken:     token,
			GenerateReport:  true,
			SaveLog:         saveLog,
		}); err != nil {
			logger.Error("Cascaded wildcard scan for %s failed: %v", domain, err)
		}
	}
}

// sanitizeTarget makes a company name safe for use as a directory name.
// It strips path separators, collapses whitespace, and removes leading dots
// to prevent path traversal (e.g. "../../etc/passwd") or hidden directories.
func sanitizeTarget(name string) string {
	// Remove path separators
	name = strings.ReplaceAll(name, "/", "_")
	name = strings.ReplaceAll(name, "\\", "_")

	// Clean the path (resolves .., removes trailing slashes)
	name = filepath.Base(filepath.Clean(name))

	// Strip leading dots (prevents hidden directories)
	name = strings.TrimLeft(name, ".")

	// Collapse internal whitespace to single space, trim edges
	fields := strings.Fields(name)
	name = strings.Join(fields, " ")

	return name
}
