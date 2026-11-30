package cli

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/scan"
)

var deleteCmd = &cobra.Command{
	Use:   "delete",
	Short: "Delete scan data from database",
	Long:  `Delete scans and related data from the database when you're done with a target.`,
}

var deleteTargetCmd = &cobra.Command{
	Use:   "target [domain]",
	Short: "Delete all data for a specific target",
	Long: `Delete all scans and related data (subdomains, ports, URLs, vulnerabilities, endpoints) 
for a specific target domain when you're done working on it.

This helps keep your database clean and saves disk space.`,
	Args: cobra.ExactArgs(1),
	Run:  runDeleteTarget,
}

var deleteScanCmd = &cobra.Command{
	Use:   "scan [scan_id]",
	Short: "Delete a specific scan by ID",
	Args:  cobra.ExactArgs(1),
	Run:   runDeleteScan,
}

var deleteOldCmd = &cobra.Command{
	Use:   "old [days]",
	Short: "Delete scans older than specified days",
	Args:  cobra.ExactArgs(1),
	Run:   runDeleteOld,
}

var deleteListCmd = &cobra.Command{
	Use:   "list",
	Short: "List all targets in database",
	Run:   runDeleteList,
}

var (
	deleteFiles  bool
	deleteVacuum bool
)

func init() {
	deleteTargetCmd.Flags().BoolVar(&deleteFiles, "files", false, "Also delete result files from disk")
	deleteTargetCmd.Flags().BoolVar(&deleteVacuum, "vacuum", true, "Run VACUUM after deletion to reclaim space")

	deleteScanCmd.Flags().BoolVar(&deleteFiles, "files", false, "Also delete result files from disk")

	deleteOldCmd.Flags().BoolVar(&deleteVacuum, "vacuum", true, "Run VACUUM after deletion")

	deleteCmd.AddCommand(deleteTargetCmd)
	deleteCmd.AddCommand(deleteScanCmd)
	deleteCmd.AddCommand(deleteOldCmd)
	deleteCmd.AddCommand(deleteListCmd)
	rootCmd.AddCommand(deleteCmd)
}

func runDeleteTarget(cmd *cobra.Command, args []string) {
	target := args[0]

	// Get stats for this target
	stats, err := database.GetTargetStats(target)
	if err != nil {
		logger.Error("Failed to get target stats: %v", err)
		return
	}

	if stats["scans"] == 0 {
		logger.Warning("No scans found for target: %s", target)
		return
	}

	// Show what will be deleted
	logger.Info("Deleting data for: %s", target)
	logger.Info("  Scans: %d, Subdomains: %d, Ports: %d, URLs: %d, Vulns: %d",
		stats["scans"], stats["subdomains"], stats["ports"], stats["urls"], stats["vulnerabilities"])

	// Snapshot scans before DB deletion so ResultDir and state files remain discoverable.
	scans, scansErr := database.GetScansByTarget(target)
	if scansErr != nil {
		logger.Warning("Could not inspect scan directories before delete: %v", scansErr)
	}

	// Delete from database
	deleted, err := database.DeleteScansByTarget(target)
	if err != nil {
		logger.Error("Failed to delete: %v", err)
		return
	}

	stateMgr := scan.NewManager(paths.StateDir())
	for _, s := range scans {
		_ = stateMgr.DeleteState(s.ID)
	}

	logger.Success("Deleted %d scan(s) for target: %s", deleted, target)

	// Optionally delete files
	if deleteFiles {
		logger.Info("Deleting result files...")
		deleteResultFiles(target, scans)
	}

	// Vacuum database
	if deleteVacuum {
		logger.Info("Reclaiming disk space...")
		if err := database.VacuumDatabase(); err != nil {
			logger.Warning("VACUUM failed: %v", err)
		}
	}

	logger.Success("Cleanup complete for: %s", target)
}

func runDeleteScan(cmd *cobra.Command, args []string) {
	scanID, ok := parseScanIDArg(args[0])
	if !ok {
		return
	}

	// Get scan info
	rec, err := database.GetScan(scanID)
	if err != nil {
		logger.Error("Scan not found: %v", err)
		return
	}

	logger.Info("Deleting scan #%d for %s...", scanID, rec.Target)

	// Delete from database
	if err := database.DeleteScan(scanID); err != nil {
		logger.Error("Failed to delete: %v", err)
		return
	}

	logger.Success("Scan #%d deleted", scanID)
	_ = scan.NewManager(paths.StateDir()).DeleteState(scanID)

	// Optionally delete files
	if deleteFiles && rec.ResultDir != "" {
		logger.Info("Deleting result files: %s", rec.ResultDir)
		if err := os.RemoveAll(rec.ResultDir); err != nil {
			logger.Warning("Failed to delete files: %v", err)
		} else {
			logger.Success("Result files deleted")
		}
	}
}

func runDeleteOld(cmd *cobra.Command, args []string) {
	days, ok := parseDaysArg(args[0])
	if !ok {
		return
	}

	logger.Info("Deleting scans older than %d days...", days)

	// Delete old scans
	deletedIDs, err := database.PurgeOldScansWithIDs(days)
	if err != nil {
		logger.Error("Failed to purge old scans: %v", err)
		return
	}

	if len(deletedIDs) == 0 {
		logger.Info("No scans older than %d days found.", days)
		return
	}

	stateMgr := scan.NewManager(paths.StateDir())
	for _, scanID := range deletedIDs {
		_ = stateMgr.DeleteState(scanID)
	}

	logger.Success("Deleted %d old scan(s)", len(deletedIDs))

	// Vacuum database
	if deleteVacuum {
		logger.Info("Reclaiming disk space...")
		if err := database.VacuumDatabase(); err != nil {
			logger.Warning("VACUUM failed: %v", err)
		}
	}
}

func runDeleteList(cmd *cobra.Command, args []string) {
	targets, err := database.GetAllTargets()
	if err != nil {
		logger.Error("Failed to get targets: %v", err)
		return
	}

	if len(targets) == 0 {
		logger.Info("No targets found in database.")
		return
	}

	logger.Section("Targets in Database")

	for _, target := range targets {
		stats, _ := database.GetTargetStats(target)
		logger.Info("%-40s  [%d scans, %d subs, %d vulns]",
			target,
			stats["scans"],
			stats["subdomains"],
			stats["vulnerabilities"])
	}

	logger.Info("\nTotal: %d targets", len(targets))
	logger.Info("\nTo delete a target's data:")
	logger.Info("  argus delete target <domain>")
}

func deleteResultFiles(target string, scans []database.Scan) {
	seenDirs := make(map[string]bool)
	for _, sc := range scans {
		if sc.ResultDir == "" {
			continue
		}
		cleanDir := filepath.Clean(sc.ResultDir)
		if seenDirs[cleanDir] {
			continue
		}
		seenDirs[cleanDir] = true
		if _, err := os.Stat(cleanDir); err == nil {
			if err := os.RemoveAll(cleanDir); err != nil {
				logger.Warning("Failed to delete %s: %v", cleanDir, err)
			} else {
				logger.SubStep("Deleted: %s", cleanDir)
			}
		}
	}

	// Also try the default location strictly contained under paths.ScansDir().
	if defaultDir, ok := safeScanSubdir(paths.ScansDir(), target); ok && !seenDirs[defaultDir] {
		if _, err := os.Stat(defaultDir); err == nil {
			if err := os.RemoveAll(defaultDir); err != nil {
				logger.Warning("Failed to delete %s: %v", defaultDir, err)
			} else {
				logger.SubStep("Deleted: %s", defaultDir)
			}
		}
	}
}

func safeScanSubdir(baseDir, target string) (string, bool) {
	if target == "" || target == "." || target == ".." || strings.ContainsAny(target, `/\`) {
		return "", false
	}
	baseClean := filepath.Clean(baseDir)
	joined := filepath.Clean(filepath.Join(baseClean, target))
	rel, err := filepath.Rel(baseClean, joined)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return joined, true
}
