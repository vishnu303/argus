package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/report"
)

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Generate reports from scan data",
	Long:  `Generate reports in various formats (Markdown, JSON, HTML, Text) from completed scans.`,
}

var reportGenerateCmd = &cobra.Command{
	Use:   "generate [scan_id]",
	Short: "Generate a report for a scan",
	Args:  cobra.ExactArgs(1),
	Run:   runReportGenerate,
}

var (
	reportFormat string
	reportOutput string
)

func init() {
	reportGenerateCmd.Flags().StringVarP(&reportFormat, "format", "f", "markdown", "Report format: markdown, json, html, text")
	reportGenerateCmd.Flags().StringVarP(&reportOutput, "output", "o", "", "Output file path (default: auto-generated)")

	reportCmd.AddCommand(reportGenerateCmd)
	rootCmd.AddCommand(reportCmd)
}

func runReportGenerate(cmd *cobra.Command, args []string) {
	validFormats := map[string]bool{"markdown": true, "json": true, "html": true, "text": true}
	if !validFormats[reportFormat] {
		logger.Error("Invalid format '%s'. Valid: markdown, json, html, text", reportFormat)
		return
	}

	scanID, ok := parseScanIDArg(args[0])
	if !ok {
		return
	}

	logger.Info("Generating report for scan #%d...", scanID)

	// Determine output path
	outputPath := reportOutput
	if outputPath == "" {
		reportsDir := paths.ReportsDir()
		if err := os.MkdirAll(reportsDir, 0755); err != nil {
			logger.Error("Failed to create reports directory: %v", err)
			return
		}

		ext := report.ExtensionFor(reportFormat)
		timestamp := time.Now().Format("20060102_150405")
		outputPath = filepath.Join(reportsDir, fmt.Sprintf("scan_%d_%s%s", scanID, timestamp, ext))
	}

	// Stream and export report in O(1) RAM
	format := report.ReportFormat(reportFormat)
	summary, err := report.ExportScan(cmd.Context(), scanID, format, outputPath)
	if err != nil {
		logger.Error("Failed to export report: %v", err)
		return
	}

	logger.Success("Report saved to: %s", outputPath)

	// Print quick summary
	logger.Info("\nSummary: %s", summary)
}
