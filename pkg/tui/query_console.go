package tui

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
	"github.com/vishnu303/argus/pkg/database"
)

type countCacheEntry struct {
	valid      bool
	scanID     int64
	dataVer    uint64
	liveOnly   bool
	severity   string
	filterText string
	total      int
}

type sortOption struct {
	mode  string
	label string
}

var tabSortOptions = [6][]sortOption{
	{{mode: "", label: "Domain"}, {mode: "live", label: "Live"}, {mode: "source", label: "Source"}},
	{{mode: "", label: "Host"}, {mode: "port", label: "Port"}, {mode: "service", label: "Service"}},
	{{mode: "", label: "Severity"}, {mode: "host", label: "Host"}, {mode: "name", label: "Name"}},
	{{mode: "", label: "URL"}, {mode: "status", label: "Status"}, {mode: "source", label: "Source"}},
	{{mode: "", label: "URL"}, {mode: "method", label: "Method"}, {mode: "source", label: "Source"}},
	{{mode: "", label: "ROI"}, {mode: "score", label: "Score"}, {mode: "status", label: "Status"}},
}

// QueryConsole state and components structure.
type QueryConsole struct {
	App         *tview.Application
	Pages       *tview.Pages
	ScanList    *tview.List
	TabsText    *tview.TextView
	Tables      [6]*tview.Table
	FilterInput *tview.InputField
	FooterText  *tview.TextView
	HeaderText  *tview.TextView

	ActiveTab  int
	ScanID     int64
	FilterText string

	showLiveOnly       bool
	vulnSeverityFilter string
	currentPage        [6]int
	pageSize           int
	sortModes          [6]string

	// Active page slices (bounded to <= pageSize rows for low-RAM operation).
	pageSubdomains []database.Subdomain
	pagePorts      []database.Port
	pageVulns      []database.Vulnerability
	pageURLs       []database.URL
	pageEndpoints  []database.Endpoint
	pageROI        []database.URLROI

	// Pagination cursors and cached filtered row counts per tab.
	pageCursors        [6]database.PageCursorPair
	pendingCursor      *database.PageCursor
	countCache         [6]countCacheEntry
	filteredTotalCount [6]int

	// Total unfiltered counts for category tab badges.
	subdomainsTotalCount int
	portsTotalCount      int
	vulnsTotalCount      int
	urlsTotalCount       int
	endpointsTotalCount  int
	roiTotalCount        int

	// Debounce timer for filtering.
	filterTimer            *time.Timer
	filterSeq              uint64
	suppressScanListChange bool

	// Async query cancellation tracking.
	queryMu     sync.Mutex
	queryCancel context.CancelFunc
	querySeq    uint64

	// Reference list of loaded scans.
	scans []database.Scan

	// Hitboxes [startX, endX) for clickable category tabs.
	tabBounds [6][2]int

	// Clipboard copy hooks, OSC 52 buffer, and status notification state.
	copyFunc     func(text string) error
	timerMu      sync.Mutex
	statusTimer  *time.Timer
	statusSeq    uint64
	oscMu        sync.Mutex
	screen       tcell.Screen
	pendingOSC52 string
	appRunning   atomic.Bool
}

// StartQueryConsole launches the interactive TUI console with the default page size (100).
func StartQueryConsole(presetScanID int64) error {
	return StartQueryConsoleWithOptions(presetScanID, 100)
}

// StartQueryConsoleWithOptions launches the interactive TUI console with an explicit page size.
func StartQueryConsoleWithOptions(presetScanID int64, pageSize int) error {
	if pageSize <= 0 {
		pageSize = 100
	}

	// Configure global transparent theme with Catppuccin color borders.
	tview.Styles.PrimitiveBackgroundColor = tcell.ColorDefault
	tview.Styles.ContrastBackgroundColor = tcell.ColorDefault
	tview.Styles.MoreContrastBackgroundColor = tcell.ColorDefault
	tview.Styles.BorderColor = tcell.GetColor(ColorBorder)
	tview.Styles.GraphicsColor = tcell.GetColor(ColorActive)
	tview.Styles.TitleColor = tcell.GetColor(ColorSapphire)

	q := &QueryConsole{
		App:          tview.NewApplication(),
		ActiveTab:    0,
		ScanID:       presetScanID,
		showLiveOnly: true,
		pageSize:     pageSize,
	}

	q.initViews()
	q.setupLayoutAndEvents()

	if err := q.loadScansHistory(presetScanID); err != nil {
		return err
	}

	q.updateBorderColors()

	q.App.SetAfterDrawFunc(func(screen tcell.Screen) {
		q.oscMu.Lock()
		q.screen = screen
		pending := q.pendingOSC52
		q.pendingOSC52 = ""
		q.oscMu.Unlock()
		if pending != "" && screen != nil {
			screen.SetClipboard([]byte(pending))
		}
	})

	q.appRunning.Store(true)
	err := q.App.SetRoot(q.buildRootLayout(), true).EnableMouse(true).Run()
	q.appRunning.Store(false)
	q.cancelActiveQuery()
	q.stopTimers()
	return err
}
