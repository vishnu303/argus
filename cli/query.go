package cli

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/tui"
	"github.com/vishnu303/argus/utils"
)

var queryCmd = &cobra.Command{
	Use:   "query [scan_id]",
	Short: "Query scan results",
	Long:  `Search and filter results from completed scans. Starts the interactive TUI console by default, or accepts subcommands for non-interactive text/JSON exports.`,
	Args:  cobra.MaximumNArgs(1),
	PersistentPostRun: func(cmd *cobra.Command, args []string) {
		resetQueryFlags()
	},
	Run: func(cmd *cobra.Command, args []string) {
		var presetScanID int64
		if len(args) > 0 {
			var ok bool
			presetScanID, ok = parseScanIDArg(args[0])
			if !ok {
				return
			}
		}

		if err := tui.StartQueryConsoleWithOptions(presetScanID, queryPageSize); err != nil {
			logger.Error("Failed to start TUI query console: %v", err)
		}
	},
}

var querySubdomainsCmd = &cobra.Command{
	Use:   "subdomains [scan_id]",
	Short: "List subdomains from a scan (defaults to latest scan)",
	Args:  cobra.MaximumNArgs(1),
	Run:   runQuerySubdomains,
}

var queryPortsCmd = &cobra.Command{
	Use:   "ports [scan_id]",
	Short: "List open ports from a scan (defaults to latest scan)",
	Args:  cobra.MaximumNArgs(1),
	Run:   runQueryPorts,
}

var queryVulnsCmd = &cobra.Command{
	Use:   "vulns [scan_id]",
	Short: "List vulnerabilities from a scan (defaults to latest scan)",
	Args:  cobra.MaximumNArgs(1),
	Run:   runQueryVulns,
}

var queryUrlsCmd = &cobra.Command{
	Use:   "urls [scan_id]",
	Short: "List URLs from a scan (defaults to latest scan)",
	Args:  cobra.MaximumNArgs(1),
	Run:   runQueryUrls,
}

var queryEndpointsCmd = &cobra.Command{
	Use:   "endpoints [scan_id]",
	Short: "List endpoints from a scan (defaults to latest scan)",
	Args:  cobra.MaximumNArgs(1),
	Run:   runQueryEndpoints,
}

var queryROICmd = &cobra.Command{
	Use:   "roi [scan_id]",
	Short: "Rank URLs by likely testing ROI (defaults to latest scan)",
	Args:  cobra.MaximumNArgs(1),
	Run:   runQueryROI,
}

var (
	queryLiveOnly   bool
	querySeverity   string
	queryOutputJSON bool
	queryGrep       string
	queryLimit      int
	queryROILimit   int
	queryOffset     int
	queryRaw        bool
	queryOutputFile string
	queryScope      bool
	queryPageSize   int
)

func resetQueryFlags() {
	queryLiveOnly = false
	querySeverity = ""
	queryOutputJSON = false
	queryGrep = ""
	queryLimit = 0
	queryROILimit = 20
	queryOffset = 0
	queryRaw = false
	queryOutputFile = ""
	queryScope = false
	queryPageSize = 100
}

func bindUniformQueryFlags(cmd *cobra.Command, limitVar *int, defaultLimit int, limitDesc string) {
	cmd.Flags().BoolVar(&queryLiveOnly, "live", false, "Filter to live/reachable targets only")
	cmd.Flags().StringVar(&queryGrep, "grep", "", "Filter results by pattern (pushed to SQL)")
	cmd.Flags().IntVar(limitVar, "limit", defaultLimit, limitDesc)
	cmd.Flags().IntVar(&queryOffset, "offset", 0, "Skip first N matching rows")
	cmd.Flags().BoolVar(&queryRaw, "raw", false, "Output raw targets only, one per line")
	cmd.Flags().BoolVar(&queryOutputJSON, "json", false, "Output as JSON")
	cmd.Flags().StringVarP(&queryOutputFile, "output", "o", "", "Write output to a file")
}

func init() {
	queryCmd.Flags().IntVar(&queryPageSize, "page-size", 100, "Number of rows per page in interactive TUI console")

	for _, sub := range []*cobra.Command{
		querySubdomainsCmd,
		queryPortsCmd,
		queryVulnsCmd,
		queryUrlsCmd,
		queryEndpointsCmd,
	} {
		bindUniformQueryFlags(sub, &queryLimit, 0, "Maximum number of results to show (0 = all)")
	}

	queryVulnsCmd.Flags().StringVar(&querySeverity, "severity", "", "Filter by severity (critical,high,medium,low,info)")

	bindUniformQueryFlags(queryROICmd, &queryROILimit, 20, "Maximum number of ranked URLs to show (0 = all)")
	queryROICmd.Flags().BoolVar(&queryScope, "scope", false, "Output plain URLs only (alias for --raw)")

	queryCmd.AddCommand(querySubdomainsCmd)
	queryCmd.AddCommand(queryPortsCmd)
	queryCmd.AddCommand(queryVulnsCmd)
	queryCmd.AddCommand(queryUrlsCmd)
	queryCmd.AddCommand(queryEndpointsCmd)
	queryCmd.AddCommand(queryROICmd)
	rootCmd.AddCommand(queryCmd)
}

func resolveQueryScanID(args []string) (int64, bool) {
	if len(args) > 0 {
		return parseScanIDArg(args[0])
	}
	id, err := database.GetLatestScanID()
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			logger.Info("No scans found.")
			return 0, false
		}
		logger.Error("Failed to find latest scan: %v", err)
		return 0, false
	}
	return id, true
}

func buildCLIQueryOpts(limit int) database.PageQueryOptions {
	if limit < 0 {
		limit = 0
	}
	offset := queryOffset
	if offset < 0 {
		offset = 0
	}
	return database.PageQueryOptions{
		LiveOnly: queryLiveOnly,
		Severity: querySeverity,
		Filter:   queryGrep,
		Limit:    limit,
		Offset:   offset,
	}
}

func shouldColorizeQueryOutput() bool {
	return queryOutputFile == "" && logger.IsStdoutTTY()
}

func writeQueryTableHeader(w io.Writer, colorize bool, cols ...string) {
	if colorize {
		logger.TableHeader(w, cols...)
		return
	}
	logger.TableHeaderPlain(w, cols...)
}

type streamTableSpec[T any] struct {
	emptyMsg    string
	resultLabel string
	headers     []string
	stream      func(ctx context.Context, scanID int64, opts database.PageQueryOptions, fn func(T) error) error
	rawLine     func(T) string
	writeRow    func(w *tabwriter.Writer, item T)
}

func runStreamTableCmd[T any](args []string, spec streamTableSpec[T]) {
	scanID, ok := resolveQueryScanID(args)
	if !ok {
		return
	}
	opts := buildCLIQueryOpts(queryLimit)
	ctx := context.Background()

	if queryOutputJSON {
		err := withOutputWriter(queryOutputFile, func(out io.Writer) error {
			return streamJSONArray(out, func(emit func(any) error) error {
				return spec.stream(ctx, scanID, opts, func(item T) error {
					return emit(item)
				})
			})
		})
		if err != nil {
			logger.Error("Failed to stream JSON %s: %v", spec.resultLabel, err)
		}
		return
	}

	if queryRaw {
		err := withOutputWriter(queryOutputFile, func(out io.Writer) error {
			bw := bufio.NewWriterSize(out, 32*1024)
			if err := spec.stream(ctx, scanID, opts, func(item T) error {
				if line := strings.TrimSpace(spec.rawLine(item)); line != "" {
					_, writeErr := bw.WriteString(line + "\n")
					return writeErr
				}
				return nil
			}); err != nil {
				return err
			}
			return bw.Flush()
		})
		if err != nil {
			logger.Error("Failed to output %s: %v", spec.resultLabel, err)
		}
		return
	}

	count := 0
	colorize := shouldColorizeQueryOutput()
	err := withOutputWriter(queryOutputFile, func(out io.Writer) error {
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		headerPrinted := false
		if err := spec.stream(ctx, scanID, opts, func(item T) error {
			if !headerPrinted {
				writeQueryTableHeader(w, colorize, spec.headers...)
				headerPrinted = true
			}
			spec.writeRow(w, item)
			count++
			if count%500 == 0 {
				return w.Flush()
			}
			return nil
		}); err != nil {
			return err
		}
		return w.Flush()
	})
	if err != nil {
		logger.Error("Failed to query %s: %v", spec.resultLabel, err)
		return
	}
	if count == 0 {
		if queryOutputFile == "" {
			logger.Info("%s", spec.emptyMsg)
		}
		return
	}
	if queryOutputFile == "" {
		logger.Print("\n")
		logger.Result(count, "%s", spec.resultLabel)
	}
}

func runQuerySubdomains(cmd *cobra.Command, args []string) {
	runStreamTableCmd(args, streamTableSpec[database.Subdomain]{
		emptyMsg:    "No subdomains found.",
		resultLabel: "subdomains",
		headers:     []string{"DOMAIN", "LIVE", "IP", "SOURCE"},
		stream:      database.StreamSubdomains,
		rawLine:     func(s database.Subdomain) string { return s.Domain },
		writeRow: func(w *tabwriter.Writer, s database.Subdomain) {
			live := "-"
			if s.IsLive {
				live = "yes"
			}
			if shouldColorizeQueryOutput() {
				if s.IsLive {
					live = logger.BrightGreen + live + logger.Reset
				} else {
					live = logger.Dim + live + logger.Reset
				}
			}
			logger.TableRow(w, s.Domain, live, s.IPAddress, s.Source)
		},
	})
}

func runQueryPorts(cmd *cobra.Command, args []string) {
	runStreamTableCmd(args, streamTableSpec[database.Port]{
		emptyMsg:    "No open ports found.",
		resultLabel: "open ports",
		headers:     []string{"HOST", "PORT", "PROTOCOL", "SERVICE"},
		stream:      database.StreamPorts,
		rawLine:     database.FormatPortTarget,
		writeRow: func(w *tabwriter.Writer, p database.Port) {
			logger.TableRow(w, p.Host, fmt.Sprintf("%d", p.Port), p.Protocol, p.Service)
		},
	})
}

func runQueryVulns(cmd *cobra.Command, args []string) {
	scanID, ok := resolveQueryScanID(args)
	if !ok {
		return
	}
	opts := buildCLIQueryOpts(queryLimit)
	ctx := context.Background()

	if queryOutputJSON {
		err := withOutputWriter(queryOutputFile, func(out io.Writer) error {
			return streamJSONArray(out, func(emit func(any) error) error {
				return database.StreamVulnerabilities(ctx, scanID, opts, func(v database.Vulnerability) error {
					return emit(v)
				})
			})
		})
		if err != nil {
			logger.Error("Failed to stream JSON vulnerabilities: %v", err)
		}
		return
	}

	if queryRaw {
		writeVulnsRaw(ctx, scanID, opts)
		return
	}

	writeVulnsGrouped(ctx, scanID, opts)
}

func writeVulnsRaw(ctx context.Context, scanID int64, opts database.PageQueryOptions) {
	err := withOutputWriter(queryOutputFile, func(out io.Writer) error {
		bw := bufio.NewWriterSize(out, 32*1024)
		if err := database.StreamVulnerabilities(ctx, scanID, opts, func(v database.Vulnerability) error {
			target := strings.TrimSpace(v.URL)
			if target == "" {
				target = strings.TrimSpace(v.Host)
			}
			if target == "" {
				return nil
			}
			_, writeErr := bw.WriteString(target + "\n")
			return writeErr
		}); err != nil {
			return err
		}
		return bw.Flush()
	})
	if err != nil {
		logger.Error("Failed to output vulnerabilities: %v", err)
	}
}

func writeVulnsGrouped(ctx context.Context, scanID int64, opts database.PageQueryOptions) {
	sevCounts := make(map[string]int)
	total := 0
	lastSev := ""
	colorize := shouldColorizeQueryOutput()
	groupedOpts := opts
	groupedOpts.SortMode = "grouped"

	err := withOutputWriter(queryOutputFile, func(out io.Writer) error {
		bw := bufio.NewWriterSize(out, 32*1024)
		err := database.StreamVulnerabilities(ctx, scanID, groupedOpts, func(v database.Vulnerability) error {
			sev := strings.ToLower(strings.TrimSpace(v.Severity))
			if sev == "" {
				sev = "unknown"
			}
			if sev != lastSev {
				lastSev = sev
				var headErr error
				if colorize {
					_, headErr = fmt.Fprintf(bw, "\n  %s%s%s\n",
						logger.SevColor(sev)+logger.Bold, strings.ToUpper(sev), logger.Reset,
					)
				} else {
					_, headErr = fmt.Fprintf(bw, "\n  %s\n", strings.ToUpper(sev))
				}
				if headErr != nil {
					return headErr
				}
			}
			sevCounts[sev]++
			total++

			details := v.Host
			if v.URL != "" {
				details += " · " + v.URL
			}
			var wErr error
			if colorize {
				_, wErr = fmt.Fprintf(bw, "  %s●%s %s%s%s %s%s%s\n",
					logger.SevColor(sev), logger.Reset,
					logger.Bold, v.Name, logger.Reset,
					logger.Dim, details, logger.Reset,
				)
			} else {
				_, wErr = fmt.Fprintf(bw, "  - %s %s\n", v.Name, details)
			}
			if wErr != nil {
				return wErr
			}
			if total%250 == 0 {
				return bw.Flush()
			}
			return nil
		})
		if err != nil {
			return err
		}
		if total > 0 {
			if _, wErr := bw.WriteString("\n"); wErr != nil {
				return wErr
			}
		}
		return bw.Flush()
	})
	if err != nil {
		logger.Error("Failed to query vulnerabilities: %v", err)
		return
	}
	if total == 0 {
		if queryOutputFile == "" {
			logger.Info("No vulnerabilities found.")
		}
		return
	}
	if queryOutputFile == "" {
		printVulnSummary(sevCounts)
	}
}

func printVulnSummary(sevCounts map[string]int) {
	logger.Section("Summary")
	printed := make(map[string]bool)
	for _, sev := range []string{"critical", "high", "medium", "low", "info", "unknown"} {
		if sevCounts[sev] > 0 {
			logger.ResultSev(sev, sevCounts[sev], "%s", sev)
			printed[sev] = true
		}
	}
	var extra []string
	for sev, count := range sevCounts {
		if !printed[sev] && count > 0 {
			extra = append(extra, sev)
		}
	}
	sort.Strings(extra)
	for _, sev := range extra {
		logger.ResultSev(sev, sevCounts[sev], "%s", sev)
	}
}

func runQueryUrls(cmd *cobra.Command, args []string) {
	runStreamTableCmd(args, streamTableSpec[database.URL]{
		emptyMsg:    "No URLs found.",
		resultLabel: "URLs",
		headers:     []string{"URL", "STATUS", "TITLE", "SOURCE"},
		stream:      database.StreamURLs,
		rawLine:     func(u database.URL) string { return u.URL },
		writeRow: func(w *tabwriter.Writer, u database.URL) {
			title := utils.Truncate(u.Title, 40)
			logger.TableRow(w, utils.TruncateURL(u.URL, 60), fmt.Sprintf("%d", u.StatusCode), title, u.Source)
		},
	})
}

func runQueryEndpoints(cmd *cobra.Command, args []string) {
	runStreamTableCmd(args, streamTableSpec[database.Endpoint]{
		emptyMsg:    "No endpoints found.",
		resultLabel: "endpoints",
		headers:     []string{"ENDPOINT", "METHOD", "SOURCE"},
		stream:      database.StreamEndpoints,
		rawLine:     func(e database.Endpoint) string { return e.URL },
		writeRow: func(w *tabwriter.Writer, e database.Endpoint) {
			logger.TableRow(w, utils.TruncateURL(e.URL, 80), e.Method, e.Source)
		},
	})
}

func runQueryROI(cmd *cobra.Command, args []string) {
	scanID, ok := resolveQueryScanID(args)
	if !ok {
		return
	}
	opts := buildCLIQueryOpts(queryROILimit)
	ctx := context.Background()

	if queryOutputJSON {
		err := withOutputWriter(queryOutputFile, func(out io.Writer) error {
			return streamJSONArray(out, func(emit func(any) error) error {
				return database.StreamROI(ctx, scanID, opts, func(t database.URLROI) error {
					return emit(t)
				})
			})
		})
		if err != nil {
			logger.Error("Failed to compute ROI targets: %v", err)
		}
		return
	}

	if queryRaw || queryScope {
		count := 0
		err := withOutputWriter(queryOutputFile, func(out io.Writer) error {
			bw := bufio.NewWriterSize(out, 32*1024)
			if err := database.StreamROI(ctx, scanID, opts, func(t database.URLROI) error {
				count++
				_, writeErr := bw.WriteString(t.URL + "\n")
				return writeErr
			}); err != nil {
				return err
			}
			return bw.Flush()
		})
		if err != nil {
			logger.Error("Failed to compute ROI targets: %v", err)
			return
		}
		if queryOutputFile == "" && count == 0 {
			logger.Info("No ROI-ranked URLs found.")
		}
		return
	}

	const maxDetailCards = 100
	var detailSample []database.URLROI
	count := 0
	colorize := shouldColorizeQueryOutput()

	err := withOutputWriter(queryOutputFile, func(out io.Writer) error {
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		headerPrinted := false
		if err := database.StreamROI(ctx, scanID, opts, func(t database.URLROI) error {
			if !headerPrinted {
				writeQueryTableHeader(w, colorize, "SCORE", "N-SCORE", "CONF", "STATUS", "URL", "SURFACES")
				headerPrinted = true
			}
			writeROITableRow(w, t, colorize)
			count++
			if len(detailSample) < maxDetailCards {
				detailSample = append(detailSample, t)
			}
			if count%500 == 0 {
				return w.Flush()
			}
			return nil
		}); err != nil {
			return err
		}
		return w.Flush()
	})
	if err != nil {
		logger.Error("Failed to compute ROI targets: %v", err)
		return
	}
	if count == 0 {
		if queryOutputFile == "" {
			logger.Info("No ROI-ranked URLs found.")
		}
		return
	}

	if queryOutputFile == "" {
		if count <= maxDetailCards {
			for _, t := range detailSample {
				printROIDetailCard(t)
			}
		}
		logger.Info("Showing %d ranked targets (first 3 per host prioritized)", count)
	}
}

func writeROITableRow(w *tabwriter.Writer, t database.URLROI, colorize bool) {
	surfaces := "-"
	if len(t.AttackSurfaces) > 0 {
		surfaces = utils.Truncate(strings.Join(t.AttackSurfaces, ","), 30)
	}
	nScore := fmt.Sprintf("%d", t.NormalizedScore)
	if colorize {
		switch {
		case t.NormalizedScore >= 70:
			nScore = logger.BrightGreen + nScore + logger.Reset
		case t.NormalizedScore >= 40:
			nScore = logger.BrightYellow + nScore + logger.Reset
		}
	}
	logger.TableRow(w,
		fmt.Sprintf("%d", t.Score),
		nScore,
		t.Confidence,
		fmt.Sprintf("%d", t.StatusCode),
		utils.TruncateURL(t.URL, 65),
		surfaces,
	)
}

func printROIDetailCard(t database.URLROI) {
	logger.Section("ROI %d (N:%d %s) - %s", t.Score, t.NormalizedScore, t.Confidence, t.URL)
	if t.Title != "" {
		logger.Print("  %sTitle:%s %s\n", logger.Dim, logger.Reset, t.Title)
	}
	if len(t.AttackSurfaces) > 0 {
		logger.Print("  %sAttack surfaces:%s %s\n", logger.Dim, logger.Reset, strings.Join(t.AttackSurfaces, ", "))
	}
	if len(t.Tech) > 0 {
		logger.Print("  %sTech:%s %s\n", logger.Dim, logger.Reset, strings.Join(t.Tech, ", "))
	}
	if len(t.Reasons) > 0 {
		logger.Print("  %sWhy it ranked:%s\n", logger.Dim, logger.Reset)
		for _, reason := range t.Reasons {
			logger.Print("    %s▸%s %s\n", logger.Dim, logger.Reset, reason)
		}
	}
	logger.Print("\n")
}
