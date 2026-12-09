package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/tools"
	"github.com/vishnu303/argus/pkg/update"
)

var (
	Mode       string
	OutputDir  string
	Verbose    bool
	ConfigPath string
	Cfg        *config.Config
)

// Version and BuildTime are injected at build time via ldflags.
// See Makefile: -X github.com/vishnu303/argus/cli.Version=...
var (
	Version   = "dev"
	BuildTime = "unknown"
)

var rootCmd = &cobra.Command{
	Use:               "argus",
	Short:             "Argus — pentesting recon framework",
	PersistentPreRunE: initializeApp,
}

func Execute() error {
	return rootCmd.Execute()
}

func init() {
	rootCmd.Long = fmt.Sprintf(`
     _                        
    / \   _ __ __ _ _   _ ___ 
   / _ \ | '__/ _' | | | / __|
  / ___ \| | | (_| | |_| \__ \
 /_/   \_\_|  \__, |\__,_|___/
              |___/           

  Automated bug bounty recon — %d tools, 2 workflows, 1 binary.

Workflows:
  wildcard  21-step domain recon & vulnerability assessment
  company   3-step org discovery (ASN, root domains, cloud assets)

Key capabilities:
  • Subdomain enumeration (passive, active, DNS brute-force, JS extraction)
  • Live host probing, TLS analysis, port scanning
  • Web crawling, URL discovery, parameter fuzzing
  • JS secret scanning, vulnerability scanning, XSS detection
  • Subdomain takeover detection, cloud infrastructure enumeration
  • Persistent SQLite database — query, diff, and export results
  • Reports in Markdown, HTML, and JSON
  • Discord, Slack, and Telegram notifications
  • WAF evasion (UA rotation, proxy, rate limiting)
  • Resume interrupted scans at any step

Modes:
  native    Tools installed in $PATH (default)
  docker    Tools run inside Docker containers

Getting started:
  argus setup                     Install all tools
  argus wildcard -d target.com    Run full 21-step recon
  argus company -n "Company Inc"  Run company discovery
  argus status                    View scan dashboard
  argus query vulns 1             Query vulnerabilities
  argus report generate 1         Generate report`, len(tools.GetAllTools()))

	rootCmd.SilenceErrors = true
	rootCmd.PersistentFlags().StringVarP(&Mode, "mode", "m", "native", "Execution mode: 'native' or 'docker'")
	rootCmd.PersistentFlags().StringVarP(&OutputDir, "output", "o", "", "Directory to store results")
	rootCmd.PersistentFlags().BoolVarP(&Verbose, "verbose", "v", false, "Enable verbose logging")
	rootCmd.PersistentFlags().StringVar(&ConfigPath, "config", "", "Config file path (default: ~/.argus/config.yaml)")
}

func resolveConfigPath() string {
	if ConfigPath != "" {
		return ConfigPath
	}
	return config.GetDefaultConfigPath()
}

func isConfigOptionalCmd(cmd *cobra.Command) bool {
	if cmd == nil {
		return false
	}
	switch cmd.Name() {
	case "setup", "version":
		return true
	case "reset", "edit", "show", "path":
		return cmd.Parent() != nil && cmd.Parent().Name() == "config"
	}
	return false
}

func initializeApp(cmd *cobra.Command, args []string) error {
	// Skip config/DB init for setup, version, and recovery/inspection config subcommands
	if isConfigOptionalCmd(cmd) {
		return nil
	}

	// Determine config path
	cfgPath := resolveConfigPath()

	// Load or create config
	var err error
	Cfg, err = config.LoadOrCreate(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			logger.Warning("Config file not found, using defaults: %v", err)
			Cfg = config.DefaultConfig()
		} else {
			return fmt.Errorf("fatal: failed to load or parse configuration: %w", err)
		}
	}

	// Apply config values unless explicitly overridden by CLI flags.
	if !cmd.Flags().Changed("output") {
		OutputDir = Cfg.General.OutputDir
	}
	if !cmd.Flags().Changed("verbose") {
		Verbose = Cfg.General.Verbose
	}
	if !cmd.Flags().Changed("mode") {
		if Cfg.General.Mode != "" {
			Mode = Cfg.General.Mode
		} else {
			Mode = "native"
		}
	}

	// Validate mode
	if Mode != "native" && Mode != "docker" {
		return fmt.Errorf("invalid mode '%s'. Must be 'native' or 'docker'", Mode)
	}

	// Initialize database
	dbPath := Cfg.General.DatabasePath
	if dbPath == "" {
		dbPath = database.GetDefaultDBPath()
	}

	if err := database.Initialize(dbPath); err != nil {
		logger.Warning("Failed to initialize database: %v", err)
		logger.Warning("Some features (history, reports) may not work.")
	}

	return nil
}

func CreateOutputDir(target string) (string, error) {
	baseDir := OutputDir
	if baseDir == "" {
		baseDir = paths.ScansDir()
	}

	path := filepath.Join(baseDir, target)
	if err := os.MkdirAll(path, 0755); err != nil {
		return "", err
	}
	return path, nil
}

// Version command
var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Run: func(cmd *cobra.Command, args []string) {
		logger.Box("ARGUS "+Version, []string{
			fmt.Sprintf("%sPentesting Recon Framework%s", logger.Dim, logger.Reset),
			fmt.Sprintf("%s%d tools · 21-step wildcard · 3-step company%s", logger.Dim, len(tools.GetAllTools()), logger.Reset),
			fmt.Sprintf("%sBuilt: %s%s", logger.Dim, BuildTime, logger.Reset),
			fmt.Sprintf("%shttps://github.com/vishnu303/argus%s", logger.Dim, logger.Reset),
		})

		logger.Info("Checking for updates...")
		info, err := update.CheckForUpdates(cmd.Context(), Version)
		if err != nil {
			switch {
			case errors.Is(err, update.ErrNoReleases):
				logger.Info("(No releases published yet — nothing to compare against)")
			case Verbose:
				logger.Warning("Update check failed: %v", err)
			default:
				logger.Info("(Could not connect to GitHub to check for updates)")
			}
			return
		}

		if info.IsNewer {
			logger.Print("\n  %s▲%s %sNew version available:%s %s%s%s %s(latest)%s\n",
				logger.BrightYellow+logger.Bold, logger.Reset,
				logger.BrightYellow, logger.Reset,
				logger.BrightGreen+logger.Bold, info.LatestVersion, logger.Reset,
				logger.Dim, logger.Reset)
			logger.Print("  %sDownload / Changelog: %s%s\n\n", logger.Dim, info.URL, logger.Reset)
		} else {
			if Version == "dev" || strings.HasPrefix(Version, "dev-") {
				logger.Print("  %sLatest stable version is %s (you are running a local dev build)%s\n", logger.Dim, info.LatestVersion, logger.Reset)
			} else {
				logger.Print("  %s✓%s %sYou are running the latest version! (%s)%s\n", logger.BrightGreen, logger.Reset, logger.BrightGreen, Version, logger.Reset)
			}
		}
	},
}

func init() {
	rootCmd.AddCommand(versionCmd)
}
