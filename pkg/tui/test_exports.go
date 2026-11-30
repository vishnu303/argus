package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
	"github.com/vishnu303/argus/pkg/database"
)

var TruncateText = truncateText
var PickStepsForType = pickStepsForType
var GetTopTechnologies = getTopTechnologies

func (q *QueryConsole) LoadScanData(scanID int64) {
	q.loadScanData(scanID)
}

func (q *QueryConsole) LoadActiveTab(tabIdx int) {
	q.loadActiveTab(tabIdx)
}

func (q *QueryConsole) GetSubdomainsTotalCount() int {
	return q.subdomainsTotalCount
}

func (q *QueryConsole) GetSubdomains() []database.Subdomain {
	return q.pageSubdomains
}

func (q *QueryConsole) GetTechCacheValue(targetURL string) string {
	for _, u := range q.pageURLs {
		if u.URL == targetURL {
			if u.Tech == "" {
				return ""
			}
			var techs []string
			if err := json.Unmarshal([]byte(u.Tech), &techs); err == nil {
				return strings.Join(techs, ", ")
			}
			return u.Tech
		}
	}
	return ""
}

func (q *QueryConsole) GetFilteredTotalCountForTest(tabIdx int) int {
	return q.getFilteredCount(tabIdx)
}

func (q *QueryConsole) GetPageLenForTest(tabIdx int) int {
	return q.getPageLen(tabIdx)
}

func (q *QueryConsole) SetPageForTest(pageIdx int) {
	q.currentPage[q.ActiveTab] = pageIdx
	q.pendingCursor = nil
	q.populateTable(q.ActiveTab)
}

func NewQueryConsoleForTest(copyFn func(string) error) *QueryConsole {
	q := &QueryConsole{
		App:          tview.NewApplication(),
		ActiveTab:    0,
		showLiveOnly: true,
		pageSize:     100,
		copyFunc:     copyFn,
	}
	q.initViews()
	q.setupLayoutAndEvents()
	return q
}

func (q *QueryConsole) LoadScansHistoryForTest(presetScanID int64) error {
	return q.loadScansHistory(presetScanID)
}

func (q *QueryConsole) SwitchTabForTest(tabIdx int) {
	q.switchTab(tabIdx)
}

func (q *QueryConsole) GetRowLinkForTest(tabIdx, dataIdx int) string {
	return q.getRowLink(tabIdx, dataIdx)
}

func (q *QueryConsole) GetTabBoundsForTest(tabIdx int) [2]int {
	return q.tabBounds[tabIdx]
}

func (q *QueryConsole) CopySelectedForTest() {
	q.copySelectedRowLink()
}

func (q *QueryConsole) SetShowLiveOnlyForTest(liveOnly bool) {
	q.showLiveOnly = liveOnly
	q.currentPage = [6]int{}
	q.pageCursors = [6]database.PageCursorPair{}
	q.pendingCursor = nil
	q.populateTable(q.ActiveTab)
}

func (q *QueryConsole) SetPageSizeForTest(size int) {
	q.pageSize = size
	q.pendingCursor = nil
	q.populateTable(q.ActiveTab)
}

func (q *QueryConsole) NextPageForTest() {
	q.nextPage()
}

func (q *QueryConsole) PrevPageForTest() {
	q.prevPage()
}

func (q *QueryConsole) FirstPageForTest() {
	q.firstPage()
}

func (q *QueryConsole) LastPageForTest() {
	q.lastPage()
}

func (q *QueryConsole) JumpPagesForTest(delta int) {
	q.jumpPages(delta)
}

func (q *QueryConsole) GoToPageForTest(pageIdx int) {
	q.goToPage(pageIdx)
}

func (q *QueryConsole) GetCurrentPageForTest(tabIdx int) int {
	return q.currentPage[tabIdx]
}

func (q *QueryConsole) SetSortModeForTest(sortMode string) {
	q.sortModes[q.ActiveTab] = sortMode
	q.currentPage[q.ActiveTab] = 0
	q.pendingCursor = nil
	q.populateTable(q.ActiveTab)
}

func (q *QueryConsole) CycleSortModeForTest(step int) {
	q.cycleSortMode(step)
}

func (q *QueryConsole) GetSortModeForTest(tabIdx int) string {
	return q.sortModes[tabIdx]
}

func (q *QueryConsole) HasCountCacheForTest(tabIdx int) bool {
	return q.countCache[tabIdx].valid
}

func (q *QueryConsole) HandleUnfocusedRuneForTest(r rune) bool {
	return q.handleUnfocusedRune(r)
}

func (q *QueryConsole) ExportFilteredForTest(outPath string) (int, error) {
	return exportFilteredLinksWithCtx(context.Background(), exportSnapshot{
		scanID:     q.ScanID,
		tabIdx:     q.ActiveTab,
		liveOnly:   q.showLiveOnly,
		severity:   q.vulnSeverityFilter,
		filter:     strings.TrimSpace(strings.ToLower(q.FilterText)),
		sortMode:   q.sortModes[q.ActiveTab],
		outputPath: outPath,
	})
}

func (q *QueryConsole) SetFilterForTest(filter string) {
	q.FilterText = filter
	q.currentPage = [6]int{}
	q.pageCursors = [6]database.PageCursorPair{}
	q.pendingCursor = nil
	q.populateTable(q.ActiveTab)
}

func (q *QueryConsole) GetPageCursorsForTest(tabIdx int) database.PageCursorPair {
	return q.pageCursors[tabIdx]
}

// RunDashboardDeleteConfirmForTest opens the dashboard delete confirm modal and activates "Yes".
func RunDashboardDeleteConfirmForTest(s database.Scan) (hasConfirm, hasError bool) {
	d := &dashboard{
		app:        tview.NewApplication(),
		leftList:   tview.NewList(),
		middleText: tview.NewTextView(),
		rightText:  tview.NewTextView(),
		topStats:   tview.NewTextView(),
		pages:      tview.NewPages(),
	}
	d.pages.AddPage("main", d.leftList, true, true)
	d.app.SetRoot(d.pages, true)
	d.showDeleteConfirm(s)
	_, front := d.pages.GetFrontPage()
	if modal, ok := front.(*tview.Modal); ok {
		d.app.SetFocus(modal)
		if ih := modal.InputHandler(); ih != nil {
			ih(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone), func(p tview.Primitive) { d.app.SetFocus(p) })
		}
	}
	return d.pages.HasPage("delete_confirm"), d.pages.HasPage("delete_error")
}

func (q *QueryConsole) BuildRootLayoutForTest() *tview.Flex {
	return q.buildRootLayout()
}

func (q *QueryConsole) SetCopyFuncForTest(fn func(string) error) {
	q.copyFunc = fn
}

func (q *QueryConsole) QueueOSC52ForTest(text string) bool {
	return q.queueOSC52(text)
}

func ClipboardCommandNamesForTest(goos, text string, env map[string]string, available []string, isWSL bool) [][]string {
	availSet := make(map[string]bool, len(available))
	for _, a := range available {
		availSet[a] = true
	}
	cmds := clipboardCommandCandidates(
		goos,
		text,
		func(k string) string { return env[k] },
		func(name string) (string, error) {
			if availSet[name] {
				return filepath.Base(name), nil
			}
			return "", fmt.Errorf("not found: %s", name)
		},
		isWSL,
	)
	out := make([][]string, len(cmds))
	for i, c := range cmds {
		entry := make([]string, 0, 1+len(c.args))
		entry = append(entry, c.name)
		entry = append(entry, c.args...)
		out[i] = entry
	}
	return out
}
