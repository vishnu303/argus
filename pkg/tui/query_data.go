package tui

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rivo/tview"
	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/paths"
)

// loadScansHistory queries database for the scan runs history list.
func (q *QueryConsole) loadScansHistory(presetScanID int64) error {
	scans, err := database.GetRecentScans(50)
	if err != nil {
		return fmt.Errorf("failed to fetch scans: %w", err)
	}
	q.scans = scans

	if len(q.scans) == 0 {
		q.ScanList.AddItem("No scans found.", "Run a scan target first.", 0, nil)
	} else {
		presetIdx := 0
		foundPreset := presetScanID <= 0
		for idx, s := range q.scans {
			statusSymbol := "[ ]"
			switch s.Status {
			case database.StatusCompleted:
				statusSymbol = "[+]"
			case database.StatusFailed:
				statusSymbol = "[-]"
			case database.StatusRunning:
				statusSymbol = "[*]"
			}

			if presetScanID > 0 && s.ID == presetScanID {
				presetIdx = idx
				foundPreset = true
			}

			dateStr := s.StartedAt.Format("2006-01-02 15:04")
			q.ScanList.AddItem(fmt.Sprintf("%s #%d %s", tview.Escape(statusSymbol), s.ID, tview.Escape(s.Target)), dateStr, 0, nil)
		}

		// Suppress ScanList.SetChangedFunc while positioning initial selection so
		// loadScanData executes exactly once.
		q.suppressScanListChange = true
		q.ScanList.SetCurrentItem(presetIdx)
		q.suppressScanListChange = false
		q.loadScanData(q.scans[presetIdx].ID)

		if presetScanID > 0 && !foundPreset {
			q.setFooterStatus(fmt.Sprintf(" [%s]⚠ Scan #%d not found — showing #%d[-]", ColorYellow, presetScanID, q.scans[0].ID))
		}
	}
	return nil
}

// loadScanData prepares scan counts and loads the active tab page from SQLite.
func (q *QueryConsole) loadScanData(scanID int64) {
	q.cancelActiveQuery()
	q.closeOpenModals()
	q.ScanID = scanID

	// Reset page indices, cursors, cached counts, and filters.
	q.currentPage = [6]int{}
	q.filteredTotalCount = [6]int{}
	q.pageCursors = [6]database.PageCursorPair{}
	q.countCache = [6]countCacheEntry{}
	q.pendingCursor = nil
	q.vulnSeverityFilter = ""
	q.showLiveOnly = true

	// Clear filter input UI safely without triggering extra draws/reloads.
	q.timerMu.Lock()
	if q.filterTimer != nil {
		q.filterTimer.Stop()
	}
	q.filterSeq++
	q.timerMu.Unlock()
	q.FilterText = ""
	if q.FilterInput != nil {
		q.FilterInput.SetText("")
	}

	// Release all loaded page slices from the old scan.
	for idx := 0; idx < 6; idx++ {
		q.releaseTabMemory(idx)
	}

	// Load counts via index-only queries (also sets header text and calls drawTabs).
	q.loadScanCounts(scanID)

	// Load active tab's current page (live-host temp index refreshes lazily if needed).
	q.loadActiveTab(q.ActiveTab)
}

type pageFetchRequest struct {
	tabIndex   int
	scanID     int64
	liveOnly   bool
	severity   string
	filter     string
	sortMode   string
	page       int
	pageSize   int
	knownTotal int
	dataVer    uint64
	cursor     *database.PageCursor
}

type pageFetchResult struct {
	subdomains []database.Subdomain
	ports      []database.Port
	vulns      []database.Vulnerability
	urls       []database.URL
	endpoints  []database.Endpoint
	roi        []database.URLROI
	total      int
	cursors    database.PageCursorPair
	err        error
}

func (q *QueryConsole) cancelActiveQuery() {
	q.queryMu.Lock()
	defer q.queryMu.Unlock()
	if q.queryCancel != nil {
		q.queryCancel()
		q.queryCancel = nil
	}
	q.querySeq++
}

func (q *QueryConsole) startQueryContext() (uint64, context.Context, context.CancelFunc) {
	q.queryMu.Lock()
	defer q.queryMu.Unlock()
	if q.queryCancel != nil {
		q.queryCancel()
	}
	q.querySeq++
	seq := q.querySeq
	ctx, cancel := context.WithCancel(context.Background())
	q.queryCancel = cancel
	return seq, ctx, cancel
}

func (q *QueryConsole) isCurrentQuery(seq uint64, scanID int64) bool {
	q.queryMu.Lock()
	defer q.queryMu.Unlock()
	return q.querySeq == seq && q.ScanID == scanID
}

func (q *QueryConsole) cachedTotalFor(req pageFetchRequest) int {
	c := q.countCache[req.tabIndex]
	if !c.valid || c.scanID != req.scanID || c.dataVer != req.dataVer ||
		c.liveOnly != req.liveOnly || c.filterText != req.filter {
		return -1
	}
	if req.tabIndex == 2 && c.severity != req.severity {
		return -1
	}
	return c.total
}

func (q *QueryConsole) buildPageFetchRequest(tabIndex int) pageFetchRequest {
	pageSize := q.pageSize
	if pageSize <= 0 {
		pageSize = 100
	}
	if q.currentPage[tabIndex] < 0 {
		q.currentPage[tabIndex] = 0
	}

	cursor := q.pendingCursor
	q.pendingCursor = nil
	if cursor != nil && (q.sortModes[tabIndex] != "" || q.currentPage[tabIndex] == 0) {
		cursor = nil
	}

	req := pageFetchRequest{
		tabIndex: tabIndex,
		scanID:   q.ScanID,
		liveOnly: q.showLiveOnly,
		severity: q.vulnSeverityFilter,
		filter:   strings.TrimSpace(strings.ToLower(q.FilterText)),
		sortMode: q.sortModes[tabIndex],
		page:     q.currentPage[tabIndex],
		pageSize: pageSize,
		dataVer:  database.CurrentDataVersion(),
		cursor:   cursor,
	}
	req.knownTotal = q.cachedTotalFor(req)
	return req
}

func runFetchWithClamp(ctx context.Context, req pageFetchRequest) (pageFetchRequest, pageFetchResult) {
	res := executePageFetch(ctx, req)
	if ctx.Err() != nil || res.total <= 0 {
		return req, res
	}
	totalPages := (res.total + req.pageSize - 1) / req.pageSize
	if req.page >= totalPages || (req.cursor != nil && resultPageLen(req.tabIndex, res) == 0) {
		if req.page >= totalPages {
			req.page = totalPages - 1
		}
		req.cursor = nil
		res = executePageFetch(ctx, req)
	}
	return req, res
}

// populateTable fetches one page from SQLite with current filters and renders columns.
// When the UI event loop is running, queries run asynchronously via QueryContext so rapid
// filter/tab inputs remain responsive and stale queries are cancelled immediately.
func (q *QueryConsole) populateTable(tabIndex int) {
	if tabIndex < 0 || tabIndex >= len(q.Tables) || q.Tables[tabIndex] == nil {
		return
	}
	req := q.buildPageFetchRequest(tabIndex)
	seq, ctx, cancel := q.startQueryContext()

	if !q.appRunning.Load() || q.App == nil {
		defer cancel()
		clampedReq, res := runFetchWithClamp(ctx, req)
		q.currentPage[tabIndex] = clampedReq.page
		q.applyPageResult(clampedReq, res)
		return
	}

	q.renderLoadingState(tabIndex)
	go func() {
		defer cancel()
		clampedReq, res := runFetchWithClamp(ctx, req)
		if ctx.Err() != nil || !q.appRunning.Load() || q.App == nil {
			return
		}
		q.App.QueueUpdateDraw(func() {
			if !q.appRunning.Load() || !q.isCurrentQuery(seq, clampedReq.scanID) {
				return
			}
			q.currentPage[clampedReq.tabIndex] = clampedReq.page
			q.applyPageResult(clampedReq, res)
		})
	}()
}

func executePageFetch(ctx context.Context, req pageFetchRequest) pageFetchResult {
	var res pageFetchResult
	opts := database.PageQueryOptions{
		LiveOnly:      req.liveOnly,
		Severity:      req.severity,
		Filter:        req.filter,
		SortMode:      req.sortMode,
		Limit:         req.pageSize,
		Offset:        req.page * req.pageSize,
		KnownTotal:    req.knownTotal,
		Cursor:        req.cursor,
		ResultCursors: &res.cursors,
	}

	switch req.tabIndex {
	case 0:
		res.subdomains, res.total, res.err = database.QuerySubdomainsPageWithOpts(ctx, req.scanID, opts)
	case 1:
		res.ports, res.total, res.err = database.QueryPortsPageWithOpts(ctx, req.scanID, opts)
	case 2:
		res.vulns, res.total, res.err = database.QueryVulnerabilitiesPageWithOpts(ctx, req.scanID, opts)
	case 3:
		res.urls, res.total, res.err = database.QueryURLsPageWithOpts(ctx, req.scanID, opts)
	case 4:
		res.endpoints, res.total, res.err = database.QueryEndpointsPageWithOpts(ctx, req.scanID, opts)
	case 5:
		res.roi, res.total, res.err = database.QueryROIPageWithOpts(ctx, req.scanID, opts)
	}
	if res.err != nil {
		logger.FileDebug("Query page tab %d error: %v", req.tabIndex, res.err)
	}
	return res
}

func resultPageLen(tabIndex int, res pageFetchResult) int {
	switch tabIndex {
	case 0:
		return len(res.subdomains)
	case 1:
		return len(res.ports)
	case 2:
		return len(res.vulns)
	case 3:
		return len(res.urls)
	case 4:
		return len(res.endpoints)
	case 5:
		return len(res.roi)
	default:
		return 0
	}
}

func (q *QueryConsole) storePageSlice(tabIndex int, res pageFetchResult) {
	switch tabIndex {
	case 0:
		q.pageSubdomains = res.subdomains
	case 1:
		q.pagePorts = res.ports
	case 2:
		q.pageVulns = res.vulns
	case 3:
		q.pageURLs = res.urls
	case 4:
		q.pageEndpoints = res.endpoints
	case 5:
		q.pageROI = res.roi
	}
}

func (q *QueryConsole) applyPageResult(req pageFetchRequest, res pageFetchResult) {
	table := q.Tables[req.tabIndex]
	if table == nil {
		return
	}
	table.Clear()

	q.storePageSlice(req.tabIndex, res)
	q.pageCursors[req.tabIndex] = res.cursors
	count := res.total
	if res.err != nil {
		count = 0
	} else {
		q.countCache[req.tabIndex] = countCacheEntry{
			valid:      true,
			scanID:     req.scanID,
			dataVer:    req.dataVer,
			liveOnly:   req.liveOnly,
			severity:   req.severity,
			filterText: req.filter,
			total:      count,
		}
	}

	totalPages := 0
	if count > 0 {
		totalPages = (count + req.pageSize - 1) / req.pageSize
		if q.currentPage[req.tabIndex] >= totalPages {
			q.currentPage[req.tabIndex] = totalPages - 1
		}
	} else {
		q.currentPage[req.tabIndex] = 0
	}
	q.filteredTotalCount[req.tabIndex] = count

	start := q.currentPage[req.tabIndex] * req.pageSize
	end := start + q.getPageLen(req.tabIndex)
	if end > count {
		end = count
	}

	q.renderTabTable(req.tabIndex, table, req.filter, start, end, count, totalPages)

	if end > start {
		table.Select(1, 0)
	} else {
		table.Select(0, 0)
	}
	table.ScrollToBeginning()
	q.updateFooter(req.tabIndex)
}

// loadScanCounts loads index-only counts of findings and updates category headers.
func (q *QueryConsole) loadScanCounts(scanID int64) {
	counts, err := database.GetTUIScanCounts(context.Background(), scanID)
	if err != nil {
		logger.FileDebug("GetTUIScanCounts error: %v", err)
		return
	}

	q.subdomainsTotalCount = counts.Subdomains
	q.portsTotalCount = counts.Ports
	q.vulnsTotalCount = counts.Vulns
	q.urlsTotalCount = counts.URLs
	q.endpointsTotalCount = counts.Endpoints
	q.roiTotalCount = counts.URLs

	var currentScan *database.Scan
	for _, s := range q.scans {
		if s.ID == scanID {
			currentScan = &s
			break
		}
	}

	if q.HeaderText != nil && currentScan != nil {
		statusSymbol := "[+]"
		statusColor := ColorGreen
		switch currentScan.Status {
		case database.StatusFailed:
			statusSymbol = "[-]"
			statusColor = ColorRed
		case database.StatusRunning:
			statusSymbol = "[*]"
			statusColor = ColorYellow
		case database.StatusCancelled:
			statusSymbol = "[ ]"
			statusColor = ColorBlue
		}

		q.HeaderText.SetText(fmt.Sprintf(
			" [%s::b]ARGUS RECON CONSOLE[-]  |  Active Scan: [#ffffff::b]%s[-] (ID: #%d)  |  Status: [%s]%s %s[-]",
			ColorActive, tview.Escape(currentScan.Target), currentScan.ID, statusColor, tview.Escape(statusSymbol), tview.Escape(strings.ToUpper(currentScan.Status)),
		))
	}

	q.drawTabs()
}

// loadActiveTab populates the active tab's current SQL page without preloading the whole table.
func (q *QueryConsole) loadActiveTab(tabIdx int) {
	q.populateTable(tabIdx)
}

// releaseTabMemory clears page slices so inactive tabs do not retain memory on low-RAM hosts.
func (q *QueryConsole) releaseTabMemory(tabIdx int) {
	switch tabIdx {
	case 0:
		q.pageSubdomains = nil
	case 1:
		q.pagePorts = nil
	case 2:
		q.pageVulns = nil
	case 3:
		q.pageURLs = nil
	case 4:
		q.pageEndpoints = nil
	case 5:
		q.pageROI = nil
	}
}

func (q *QueryConsole) getFilteredCount(tabIdx int) int {
	if tabIdx < 0 || tabIdx >= len(q.filteredTotalCount) {
		return 0
	}
	return q.filteredTotalCount[tabIdx]
}

func (q *QueryConsole) getPageLen(tabIdx int) int {
	switch tabIdx {
	case 0:
		return len(q.pageSubdomains)
	case 1:
		return len(q.pagePorts)
	case 2:
		return len(q.pageVulns)
	case 3:
		return len(q.pageURLs)
	case 4:
		return len(q.pageEndpoints)
	case 5:
		return len(q.pageROI)
	}
	return 0
}

func (q *QueryConsole) totalPagesForTab(tabIdx int) int {
	count := q.getFilteredCount(tabIdx)
	if count <= 0 {
		return 0
	}
	pageSize := q.pageSize
	if pageSize <= 0 {
		pageSize = 100
	}
	return (count + pageSize - 1) / pageSize
}

func (q *QueryConsole) nextPage() {
	tab := q.ActiveTab
	totalPages := q.totalPagesForTab(tab)
	if totalPages == 0 || q.currentPage[tab] >= totalPages-1 {
		return
	}
	if q.sortModes[tab] == "" && q.pageCursors[tab].Last != nil {
		cur := *q.pageCursors[tab].Last
		cur.Direction = 1
		q.pendingCursor = &cur
	} else {
		q.pendingCursor = nil
	}
	q.currentPage[tab]++
	q.populateTable(tab)
}

func (q *QueryConsole) prevPage() {
	tab := q.ActiveTab
	if q.currentPage[tab] <= 0 {
		return
	}
	if q.currentPage[tab]-1 == 0 {
		q.pendingCursor = nil
	} else if q.sortModes[tab] == "" && q.pageCursors[tab].First != nil {
		cur := *q.pageCursors[tab].First
		cur.Direction = -1
		q.pendingCursor = &cur
	} else {
		q.pendingCursor = nil
	}
	q.currentPage[tab]--
	q.populateTable(tab)
}

func (q *QueryConsole) firstPage() {
	tab := q.ActiveTab
	if q.currentPage[tab] == 0 && q.getPageLen(tab) > 0 {
		return
	}
	q.currentPage[tab] = 0
	q.pendingCursor = nil
	q.populateTable(tab)
}

func (q *QueryConsole) lastPage() {
	tab := q.ActiveTab
	totalPages := q.totalPagesForTab(tab)
	if totalPages <= 0 {
		return
	}
	target := totalPages - 1
	if q.currentPage[tab] == target {
		return
	}
	q.currentPage[tab] = target
	q.pendingCursor = nil
	q.populateTable(tab)
}

func (q *QueryConsole) jumpPages(delta int) {
	tab := q.ActiveTab
	totalPages := q.totalPagesForTab(tab)
	if totalPages <= 0 {
		return
	}
	target := q.currentPage[tab] + delta
	if target < 0 {
		target = 0
	} else if target >= totalPages {
		target = totalPages - 1
	}
	if target == q.currentPage[tab] {
		return
	}
	q.currentPage[tab] = target
	q.pendingCursor = nil
	q.populateTable(tab)
}

func (q *QueryConsole) goToPage(pageIdx int) {
	tab := q.ActiveTab
	totalPages := q.totalPagesForTab(tab)
	if totalPages <= 0 {
		return
	}
	if pageIdx < 0 {
		pageIdx = 0
	} else if pageIdx >= totalPages {
		pageIdx = totalPages - 1
	}
	q.currentPage[tab] = pageIdx
	q.pendingCursor = nil
	q.populateTable(tab)
}

func (q *QueryConsole) cycleSortMode(step int) {
	tab := q.ActiveTab
	if tab < 0 || tab >= len(tabSortOptions) {
		return
	}
	opts := tabSortOptions[tab]
	idx := 0
	for i, opt := range opts {
		if opt.mode == q.sortModes[tab] {
			idx = i
			break
		}
	}
	nextIdx := (idx + step + len(opts)) % len(opts)
	q.sortModes[tab] = opts[nextIdx].mode
	q.currentPage[tab] = 0
	q.pendingCursor = nil
	q.pageCursors[tab] = database.PageCursorPair{}
	q.populateTable(tab)
}

func (q *QueryConsole) sortLabelForTab(tabIdx int) string {
	if tabIdx < 0 || tabIdx >= len(tabSortOptions) {
		return ""
	}
	opts := tabSortOptions[tabIdx]
	for _, opt := range opts {
		if opt.mode == q.sortModes[tabIdx] {
			return opt.label
		}
	}
	return opts[0].label
}

type exportSnapshot struct {
	scanID     int64
	tabIdx     int
	liveOnly   bool
	severity   string
	filter     string
	sortMode   string
	outputPath string
}

func (q *QueryConsole) defaultExportPath(tabIdx int) string {
	tabSlugs := [6]string{"subdomains", "ports", "vulns", "urls", "endpoints", "roi"}
	slug := "results"
	if tabIdx >= 0 && tabIdx < len(tabSlugs) {
		slug = tabSlugs[tabIdx]
	}
	return filepath.Join(paths.ArgusHome(), "exports", fmt.Sprintf("scan-%d-%s.txt", q.ScanID, slug))
}

func (q *QueryConsole) startExport(outputPath string) {
	snap := exportSnapshot{
		scanID:     q.ScanID,
		tabIdx:     q.ActiveTab,
		liveOnly:   q.showLiveOnly,
		severity:   q.vulnSeverityFilter,
		filter:     strings.TrimSpace(strings.ToLower(q.FilterText)),
		sortMode:   q.sortModes[q.ActiveTab],
		outputPath: strings.TrimSpace(outputPath),
	}
	if !q.appRunning.Load() || q.App == nil {
		count, err := exportFilteredLinksWithCtx(context.Background(), snap)
		q.reportExportResult(snap.outputPath, count, err)
		return
	}

	q.setFooterStatus(fmt.Sprintf(" [%s]⏳ Exporting filtered targets to %s...[-]", ColorYellow, tview.Escape(snap.outputPath)))
	go func() {
		count, err := exportFilteredLinksWithCtx(context.Background(), snap)
		if !q.appRunning.Load() || q.App == nil {
			return
		}
		q.App.QueueUpdateDraw(func() {
			q.reportExportResult(snap.outputPath, count, err)
		})
	}()
}

func (q *QueryConsole) reportExportResult(outPath string, count int, err error) {
	if err != nil {
		q.setFooterStatus(fmt.Sprintf(" [%s::b]✗ Export failed:[-] %s", ColorRed, tview.Escape(err.Error())))
		return
	}
	q.setFooterStatus(fmt.Sprintf(" [%s::b]✓ Exported %d targets to[-] %s", ColorGreen, count, tview.Escape(outPath)))
}

func exportFilteredLinksWithCtx(ctx context.Context, snap exportSnapshot) (int, error) {
	outPath := strings.TrimSpace(snap.outputPath)
	if outPath == "" {
		return 0, fmt.Errorf("output path cannot be empty")
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil {
		return 0, err
	}
	f, err := os.Create(outPath)
	if err != nil {
		return 0, err
	}
	bw := bufio.NewWriterSize(f, 32*1024)
	written := 0
	opts := database.PageQueryOptions{
		LiveOnly: snap.liveOnly,
		Severity: snap.severity,
		Filter:   snap.filter,
		SortMode: snap.sortMode,
	}
	streamErr := database.StreamFilteredLinks(ctx, snap.tabIdx, snap.scanID, opts, func(link string) error {
		if _, err := bw.WriteString(link + "\n"); err != nil {
			return err
		}
		written++
		return nil
	})
	flushErr := bw.Flush()
	closeErr := f.Close()
	if streamErr != nil {
		return written, streamErr
	}
	if flushErr != nil {
		return written, flushErr
	}
	if closeErr != nil {
		return written, closeErr
	}
	return written, nil
}
