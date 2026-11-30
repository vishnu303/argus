package tui

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
	"github.com/vishnu303/argus/pkg/database"
)

// initViews initializes TUI layout components.
func (q *QueryConsole) initViews() {
	// 1. Header Text.
	q.HeaderText = tview.NewTextView().
		SetDynamicColors(true).
		SetTextAlign(tview.AlignLeft)
	q.HeaderText.SetText(fmt.Sprintf(
		" [%s::b]ARGUS RECON CONSOLE[-] [%s::i]• Unified Query & Findings Explorer[-]",
		ColorActive, ColorSapphire,
	))

	// 2. Scan Selector Sidebar (Left).
	q.ScanList = tview.NewList().
		ShowSecondaryText(true)
	q.ScanList.SetBorder(true).
		SetTitle(" SCANS HISTORY ").
		SetTitleColor(tcell.GetColor(ColorSapphire)).
		SetBorderColor(tcell.GetColor(ColorBorder))
	q.ScanList.SetSelectedTextColor(tcell.GetColor(ColorActive)).
		SetSelectedBackgroundColor(tcell.GetColor("#313244"))

	// 3. Category Tabs Bar.
	q.TabsText = tview.NewTextView().
		SetDynamicColors(true).
		SetWrap(false).
		SetTextAlign(tview.AlignLeft)
	q.drawTabs()
	q.attachTabsClickHandler()

	// 4. Tables and Pages Container.
	q.Pages = tview.NewPages()
	tabPages := []string{"subdomains", "ports", "vulns", "urls", "endpoints", "roi"}
	titles := []string{" SUBDOMAINS FINDINGS ", " OPEN PORTS ", " DISCOVERED VULNERABILITIES ", " CRAWLED URLS ", " API ENDPOINTS ", " TESTING ROI TARGETS "}

	for i := 0; i < 6; i++ {
		table := tview.NewTable().
			SetBorders(false).
			SetSelectable(true, false).
			SetFixed(1, 0)

		table.SetBorder(true).
			SetTitleColor(tcell.GetColor(ColorSapphire)).
			SetBorderColor(tcell.GetColor(ColorBorder))
		table.SetTitle(titles[i])

		selectedStyle := tcell.StyleDefault.
			Foreground(tcell.GetColor(ColorActive)).
			Background(tcell.GetColor("#313244"))
		table.SetSelectedStyle(selectedStyle)

		q.Tables[i] = table
		q.Pages.AddPage(tabPages[i], table, true, i == 0)

		idx := i
		table.SetSelectedFunc(func(row, column int) {
			if row <= 0 {
				return // Header selected
			}
			q.showDetailsPopup(idx, row-1)
		})
		q.attachTableClickHandler(idx, table)
	}

	// 5. Search / Filter Input.
	q.FilterInput = tview.NewInputField().
		SetLabel(" Filter query: ").
		SetFieldWidth(0).
		SetFieldBackgroundColor(tcell.ColorDefault)
	q.FilterInput.SetBorder(true).
		SetTitle(" REAL-TIME FILTER ").
		SetTitleColor(tcell.GetColor(ColorSapphire)).
		SetBorderColor(tcell.GetColor(ColorBorder))

	q.FilterInput.SetChangedFunc(func(text string) {
		if text == q.FilterText {
			return
		}
		q.FilterText = text

		q.timerMu.Lock()
		if q.filterTimer != nil {
			q.filterTimer.Stop()
		}
		q.filterSeq++
		seq := q.filterSeq
		if !q.appRunning.Load() || q.App == nil {
			q.timerMu.Unlock()
			return
		}
		q.filterTimer = time.AfterFunc(80*time.Millisecond, func() {
			if !q.appRunning.Load() || q.App == nil {
				return
			}
			q.App.QueueUpdateDraw(func() {
				q.timerMu.Lock()
				sameSeq := q.filterSeq == seq
				q.timerMu.Unlock()
				if !sameSeq || !q.appRunning.Load() {
					return
				}
				q.currentPage = [6]int{}
				q.pageCursors = [6]database.PageCursorPair{}
				q.pendingCursor = nil
				q.populateTable(q.ActiveTab)
			})
		})
		q.timerMu.Unlock()
	})

	// 6. Footer Help Bar.
	q.FooterText = tview.NewTextView().
		SetDynamicColors(true).
		SetTextAlign(tview.AlignLeft)
	q.updateFooter(0)
}

func (q *QueryConsole) hasOpenModal() bool {
	return q.Pages != nil && (q.Pages.HasPage("detail_modal") || q.Pages.HasPage("goto_page_modal") || q.Pages.HasPage("export_modal"))
}

func (q *QueryConsole) closeOpenModals() {
	if q.Pages == nil {
		return
	}
	for _, name := range []string{"detail_modal", "goto_page_modal", "export_modal"} {
		if q.Pages.HasPage(name) {
			q.Pages.RemovePage(name)
		}
	}
}

// setupLayoutAndEvents wires handlers and input mappings.
func (q *QueryConsole) setupLayoutAndEvents() {
	q.setupScanListHandlers()
	q.setupFocusHandlers()

	// Global Key Captures for fast navigation.
	q.App.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		if event.Key() == tcell.KeyCtrlC {
			q.stopApp()
			return nil
		}
		if q.hasOpenModal() {
			return event // Let active overlay modal capture inputs
		}
		if event = q.handleSpecialKey(event); event == nil {
			return nil
		}
		return q.handleRuneKey(event)
	})
}

func (q *QueryConsole) setupScanListHandlers() {
	q.ScanList.SetChangedFunc(func(index int, mainText string, secondaryText string, shortcut rune) {
		if q.suppressScanListChange || q.hasOpenModal() {
			return
		}
		if index < 0 || index >= len(q.scans) {
			return
		}
		q.loadScanData(q.scans[index].ID)
	})
	q.ScanList.SetMouseCapture(func(action tview.MouseAction, event *tcell.EventMouse) (tview.MouseAction, *tcell.EventMouse) {
		if q.hasOpenModal() {
			return tview.MouseConsumed, nil
		}
		return action, event
	})
	if q.FilterInput != nil {
		q.FilterInput.SetMouseCapture(func(action tview.MouseAction, event *tcell.EventMouse) (tview.MouseAction, *tcell.EventMouse) {
			if q.hasOpenModal() {
				return tview.MouseConsumed, nil
			}
			return action, event
		})
	}
}

func (q *QueryConsole) setupFocusHandlers() {
	q.ScanList.SetFocusFunc(func() { q.updateBorderColors() })
	q.FilterInput.SetFocusFunc(func() { q.updateBorderColors() })
	for i := 0; i < 6; i++ {
		q.Tables[i].SetFocusFunc(func() { q.updateBorderColors() })
	}
}

func (q *QueryConsole) handleSpecialKey(event *tcell.EventKey) *tcell.EventKey {
	switch event.Key() {
	case tcell.KeyCtrlC:
		q.stopApp()
		return nil
	case tcell.KeyTab:
		q.cycleFocus(false)
		return nil
	case tcell.KeyBacktab:
		q.cycleFocus(true)
		return nil
	case tcell.KeyCtrlF:
		if !q.FilterInput.HasFocus() {
			q.nextPage()
			return nil
		}
	case tcell.KeyCtrlB:
		if !q.FilterInput.HasFocus() {
			q.prevPage()
			return nil
		}
	case tcell.KeyEscape:
		if q.FilterInput.HasFocus() {
			q.clearFilterAndRefocusTable()
			return nil
		}
	}
	return event
}

func (q *QueryConsole) clearFilterAndRefocusTable() {
	q.timerMu.Lock()
	if q.filterTimer != nil {
		q.filterTimer.Stop()
	}
	q.filterSeq++
	q.timerMu.Unlock()
	q.FilterText = ""
	q.FilterInput.SetText("")
	q.currentPage = [6]int{}
	q.pageCursors = [6]database.PageCursorPair{}
	q.pendingCursor = nil
	q.populateTable(q.ActiveTab)
	q.App.SetFocus(q.Tables[q.ActiveTab])
	q.updateBorderColors()
}

func (q *QueryConsole) handleRuneKey(event *tcell.EventKey) *tcell.EventKey {
	if q.FilterInput != nil && q.FilterInput.HasFocus() {
		return event
	}
	if q.handleUnfocusedRune(event.Rune()) {
		return nil
	}
	return event
}

func (q *QueryConsole) handleUnfocusedRune(r rune) bool {
	return q.handleNavRune(r) || q.handleActionRune(r)
}

func (q *QueryConsole) handleNavRune(r rune) bool {
	switch r {
	case '1', '2', '3', '4', '5', '6':
		q.switchTab(int(r - '1'))
		return true
	case '[':
		q.switchTab((q.ActiveTab - 1 + 6) % 6)
		return true
	case ']':
		q.switchTab((q.ActiveTab + 1) % 6)
		return true
	case '.':
		q.nextPage()
		return true
	case ',':
		q.prevPage()
		return true
	case 'g':
		q.firstPage()
		return true
	case 'G':
		q.lastPage()
		return true
	case '>':
		q.jumpPages(10)
		return true
	case '<':
		q.jumpPages(-10)
		return true
	case ':':
		q.showGoToPageModal()
		return true
	}
	return false
}

func (q *QueryConsole) handleActionRune(r rune) bool {
	switch r {
	case 'q', 'Q':
		q.stopApp()
		return true
	case 'r', 'R':
		q.loadScanData(q.ScanID)
		return true
	case '/':
		q.App.SetFocus(q.FilterInput)
		q.updateBorderColors()
		return true
	case 'c', 'C', 'y', 'Y':
		q.copySelectedRowLink()
		return true
	case 'l', 'L':
		q.toggleLiveOnly()
		return true
	case 's', 'S':
		if q.ActiveTab == 2 {
			q.cycleSeverityFilter()
			return true
		}
	case 'o':
		q.cycleSortMode(1)
		return true
	case 'O':
		q.cycleSortMode(-1)
		return true
	case 'e', 'E':
		q.showExportModal()
		return true
	}
	return false
}

func (q *QueryConsole) toggleLiveOnly() {
	q.showLiveOnly = !q.showLiveOnly
	q.currentPage = [6]int{}
	q.pageCursors = [6]database.PageCursorPair{}
	q.pendingCursor = nil
	q.populateTable(q.ActiveTab)
}

func (q *QueryConsole) cycleSeverityFilter() {
	switch q.vulnSeverityFilter {
	case "":
		q.vulnSeverityFilter = "critical"
	case "critical":
		q.vulnSeverityFilter = "high"
	case "high":
		q.vulnSeverityFilter = "medium"
	case "medium":
		q.vulnSeverityFilter = "low"
	case "low":
		q.vulnSeverityFilter = "info"
	default:
		q.vulnSeverityFilter = ""
	}
	q.currentPage[2] = 0
	q.pendingCursor = nil
	q.pageCursors[2] = database.PageCursorPair{}
	q.populateTable(2)
}

// buildRootLayout assembles layouts in nested flex columns and rows.
func (q *QueryConsole) buildRootLayout() *tview.Flex {
	rightFlex := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(q.TabsText, 1, 0, false).
		AddItem(q.Pages, 0, 1, true).
		AddItem(q.FilterInput, 3, 0, false)

	mainFlex := tview.NewFlex().
		SetDirection(tview.FlexColumn).
		AddItem(q.ScanList, 30, 1, true).
		AddItem(rightFlex, 0, 2, false)

	return tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(q.HeaderText, 1, 0, false).
		AddItem(mainFlex, 0, 1, true).
		AddItem(q.FooterText, 1, 0, false)
}

// updateBorderColors sets high-contrast highlights for focused widgets.
func (q *QueryConsole) updateBorderColors() {
	if q.ScanList != nil {
		if q.ScanList.HasFocus() {
			q.ScanList.SetBorderColor(tcell.GetColor(ColorActive))
		} else {
			q.ScanList.SetBorderColor(tcell.GetColor(ColorBorder))
		}
	}

	activeTable := q.Tables[q.ActiveTab]
	if activeTable != nil {
		if activeTable.HasFocus() {
			activeTable.SetBorderColor(tcell.GetColor(ColorActive))
		} else {
			activeTable.SetBorderColor(tcell.GetColor(ColorBorder))
		}
	}

	if q.FilterInput != nil {
		if q.FilterInput.HasFocus() {
			q.FilterInput.SetBorderColor(tcell.GetColor(ColorActive))
		} else {
			q.FilterInput.SetBorderColor(tcell.GetColor(ColorBorder))
		}
	}
}

// cycleFocus shifts key input focus between panels sequentially.
func (q *QueryConsole) cycleFocus(reverse bool) {
	elements := []tview.Primitive{q.ScanList, q.Tables[q.ActiveTab], q.FilterInput}
	currentIdx := -1
	for i, el := range elements {
		if el.HasFocus() {
			currentIdx = i
			break
		}
	}

	nextIdx := 0
	if currentIdx != -1 {
		if reverse {
			nextIdx = (currentIdx - 1 + len(elements)) % len(elements)
		} else {
			nextIdx = (currentIdx + 1) % len(elements)
		}
	}

	q.App.SetFocus(elements[nextIdx])
	q.updateBorderColors()
}

// drawTabs renders tab labels with styling markers and records hitboxes for mouse clicks.
func (q *QueryConsole) drawTabs() {
	if q.TabsText == nil {
		return
	}
	tabNames := []string{"SUBDOMAINS", "PORTS", "VULNERABILITIES", "URLS", "ENDPOINTS", "ROI TARGETS"}
	counts := []int{
		q.subdomainsTotalCount,
		q.portsTotalCount,
		q.vulnsTotalCount,
		q.urlsTotalCount,
		q.endpointsTotalCount,
		q.roiTotalCount,
	}
	var parts []string
	x := 2 // matches leading "  "
	const sepWidth = 7
	for i, name := range tabNames {
		countStr := ""
		if len(q.scans) > 0 {
			countStr = fmt.Sprintf(" (%d)", counts[i])
		}
		var part string
		if i == q.ActiveTab {
			part = fmt.Sprintf("[%s::b]● %s%s[-]", ColorActive, name, countStr)
		} else {
			part = fmt.Sprintf("[%s]○ %s%s[-]", ColorSubtle, name, countStr)
		}
		width := tview.TaggedStringWidth(part)
		q.tabBounds[i] = [2]int{x, x + width}
		x += width + sepWidth
		parts = append(parts, part)
	}
	q.TabsText.SetText("  " + strings.Join(parts, "   |   "))
}

// switchTab shifts active findings page and updates rendering.
func (q *QueryConsole) switchTab(tabIdx int) {
	if tabIdx < 0 || tabIdx >= 6 {
		return
	}
	q.closeOpenModals()
	if tabIdx != q.ActiveTab {
		q.releaseTabMemory(q.ActiveTab)
	}
	q.pendingCursor = nil
	q.ActiveTab = tabIdx
	q.drawTabs()

	tabPages := []string{"subdomains", "ports", "vulns", "urls", "endpoints", "roi"}
	if q.Pages != nil {
		q.Pages.SwitchToPage(tabPages[tabIdx])
	}
	q.loadActiveTab(tabIdx)

	if q.App != nil {
		for _, t := range q.Tables {
			if t != nil && t.HasFocus() {
				q.App.SetFocus(q.Tables[tabIdx])
				break
			}
		}
	}
	q.updateBorderColors()
}

func (q *QueryConsole) attachTabsClickHandler() {
	if q.TabsText == nil {
		return
	}
	q.TabsText.SetMouseCapture(func(action tview.MouseAction, event *tcell.EventMouse) (tview.MouseAction, *tcell.EventMouse) {
		if q.hasOpenModal() {
			return tview.MouseConsumed, nil
		}
		if event == nil {
			return action, event
		}
		x, y := event.Position()
		if !q.TabsText.InInnerRect(x, y) {
			return action, event
		}
		if action == tview.MouseLeftDown {
			return tview.MouseConsumed, nil
		}
		if action != tview.MouseLeftClick && action != tview.MouseLeftDoubleClick {
			return action, event
		}
		rectX, _, _, _ := q.TabsText.GetInnerRect()
		relX := x - rectX
		for i, bounds := range q.tabBounds {
			if relX >= bounds[0] && relX < bounds[1] {
				q.switchTab(i)
				return tview.MouseConsumed, nil
			}
		}
		return tview.MouseConsumed, nil
	})
}

func (q *QueryConsole) addCenteredInputModal(
	pageName, title, label, initialText string,
	width int,
	acceptFn func(text string, lastChar rune) bool,
	onSubmit func(text string),
) {
	if q.Pages == nil {
		return
	}
	input := tview.NewInputField().
		SetLabel(label).
		SetText(initialText).
		SetFieldWidth(0).
		SetFieldBackgroundColor(tcell.ColorDefault)
	if acceptFn != nil {
		input.SetAcceptanceFunc(acceptFn)
	}
	input.SetBorder(true).
		SetTitle(title).
		SetTitleColor(tcell.GetColor(ColorSapphire)).
		SetBorderColor(tcell.GetColor(ColorActive))

	closeModal := func() {
		q.Pages.RemovePage(pageName)
		if q.App != nil && q.Tables[q.ActiveTab] != nil {
			q.App.SetFocus(q.Tables[q.ActiveTab])
		}
		q.updateBorderColors()
	}

	input.SetDoneFunc(func(key tcell.Key) {
		val := input.GetText()
		closeModal()
		if key == tcell.KeyEnter && onSubmit != nil {
			onSubmit(val)
		}
	})

	modal := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(nil, 0, 1, false).
		AddItem(tview.NewFlex().
			SetDirection(tview.FlexColumn).
			AddItem(nil, 0, 1, false).
			AddItem(input, width, 1, true).
			AddItem(nil, 0, 1, false), 3, 1, true).
		AddItem(nil, 0, 1, false)

	q.Pages.AddPage(pageName, modal, true, true)
	if q.App != nil {
		q.App.SetFocus(input)
	}
}

func (q *QueryConsole) showGoToPageModal() {
	totalPages := q.totalPagesForTab(q.ActiveTab)
	if totalPages <= 1 {
		q.setFooterStatus(fmt.Sprintf(" [%s]ℹ Only %d page available[-]", ColorBlue, max(1, totalPages)))
		return
	}
	title := fmt.Sprintf(" GO TO PAGE (1-%d) ", totalPages)
	initial := strconv.Itoa(q.currentPage[q.ActiveTab] + 1)
	acceptDigits := func(text string, lastChar rune) bool {
		return lastChar >= '0' && lastChar <= '9'
	}
	q.addCenteredInputModal("goto_page_modal", title, " Page #: ", initial, 42, acceptDigits, func(val string) {
		p, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil || p < 1 {
			return
		}
		q.goToPage(p - 1)
	})
}

func (q *QueryConsole) showExportModal() {
	if q.ScanID <= 0 {
		q.setFooterStatus(fmt.Sprintf(" [%s]No scan selected to export[-]", ColorRed))
		return
	}
	defaultPath := q.defaultExportPath(q.ActiveTab)
	q.addCenteredInputModal("export_modal", " EXPORT FILTERED TARGETS ", " Output path: ", defaultPath, 76, nil, func(val string) {
		q.startExport(val)
	})
}

func (q *QueryConsole) stopTimers() {
	q.timerMu.Lock()
	defer q.timerMu.Unlock()
	if q.filterTimer != nil {
		q.filterTimer.Stop()
		q.filterTimer = nil
	}
	q.filterSeq++
	if q.statusTimer != nil {
		q.statusTimer.Stop()
		q.statusTimer = nil
	}
	q.statusSeq++
}

func (q *QueryConsole) stopApp() {
	q.appRunning.Store(false)
	q.cancelActiveQuery()
	q.stopTimers()
	if q.App != nil {
		q.App.Stop()
	}
}
