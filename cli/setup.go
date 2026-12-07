// Package cli – Setup command
//
// This file is intentionally thin. It only contains the cobra command
// definition and a single call into pkg/setup.Run().
// All installation logic lives in the setup package.
package cli

import (
	"github.com/spf13/cobra"

	s "github.com/vishnu303/argus/pkg/setup"
)

// ─────────────────────────────────────────────────────────────
// CLI flags
// ─────────────────────────────────────────────────────────────

var (
	setupUpdate       bool
	setupForce        bool
	setupTools        []string
	setupSkipSecLists bool
)

// ─────────────────────────────────────────────────────────────
// Cobra command
// ─────────────────────────────────────────────────────────────

var setupCmd = &cobra.Command{
	Use:   "setup",
	Short: "Install or update all dependency tools",
	Long: `Installs or updates the tools required for native execution mode.

Categories:
  - Go runtime:   installed to ~/.local/go (no sudo required)
  - Go tools:     subfinder, httpx, nuclei, katana, naabu, etc. (installed to ~/go/bin)
  - Python tools: cloud_enum, sublist3r (installed to ~/.local/bin)
  - Rust tools:   x8 (installed to ~/.local/bin)
  - From source:  massdns (installed to ~/go/bin)
  - Wordlists:    SecLists (installed to ~/.argus/seclists)

Already-installed tools are skipped during normal setup.
Use --update to check upstream versions and update outdated tools, Nuclei templates,
and wordlists without needlessly rebuilding tools that are already current.
Combine --update --force (or --force) to unconditionally rebuild/reinstall tools.
All output is logged to ~/.argus/logs/setup_<timestamp>.log for debugging.

Usage:
  argus setup                        # Install missing tools
  argus setup --update               # Update outdated tools, templates, and wordlists
  argus setup --update --force       # Force rebuild/reinstall all tools regardless of version
  argus setup --update --tool nuclei # Update only a specific tool or section (go, python, x8, massdns, seclists, templates)
  argus setup --update --skip-seclists
  argus setup --verbose              # Show live install output`,
	RunE: runSetup,
}

func init() {
	setupCmd.Flags().BoolVar(&setupUpdate, "update", false, "Update outdated tools, templates, and wordlists")
	setupCmd.Flags().BoolVar(&setupForce, "force", false, "Force reinstall even when installed version matches latest")
	setupCmd.Flags().StringSliceVar(&setupTools, "tool", nil, "Limit setup/update to specific tools or sections (e.g. nuclei,subfinder,seclists)")
	setupCmd.Flags().BoolVar(&setupSkipSecLists, "skip-seclists", false, "Skip installing or updating SecLists wordlists")
	rootCmd.AddCommand(setupCmd)
}

// ─────────────────────────────────────────────────────────────
// runSetup — cobra handler
// ─────────────────────────────────────────────────────────────

func runSetup(cmd *cobra.Command, args []string) error {
	return s.Run(cmd.Context(), s.RunConfig{
		Verbose:        Verbose,
		ForceUpdate:    setupUpdate || setupForce,
		ForceReinstall: setupForce,
		Tools:          setupTools,
		SkipSecLists:   setupSkipSecLists,
	})
}
