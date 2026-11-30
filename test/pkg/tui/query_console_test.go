package tui_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/tui"
)

func setupQueryConsoleTestDB(t *testing.T) (int64, func()) {
	t.Helper()

	tempDir, err := os.MkdirTemp("", "argus_query_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}

	dbPath := filepath.Join(tempDir, "test.db")
	if err := database.Initialize(dbPath); err != nil {
		os.RemoveAll(tempDir)
		t.Fatalf("failed to initialize db: %v", err)
	}

	scanObj, err := database.CreateScan("example.com", "wildcard", tempDir, "{}")
	if err != nil {
		database.DB.Close()
		database.DB = nil
		os.RemoveAll(tempDir)
		t.Fatalf("failed to insert scan: %v", err)
	}

	cleanup := func() {
		if database.DB != nil {
			database.DB.Close()
			database.DB = nil
		}
		os.RemoveAll(tempDir)
	}
	return scanObj.ID, cleanup
}

func TestQueryConsoleLoadAndLowMemoryPagination(t *testing.T) {
	scanID, cleanup := setupQueryConsoleTestDB(t)
	defer cleanup()

	// Insert >50,000 subdomains (50,050) to verify there is no 50k truncation cap
	// while keeping only a single page (<=100 rows) in TUI memory.
	const totalSubs = 50050
	domains := make([]string, 0, totalSubs)
	for i := 1; i <= totalSubs; i++ {
		domains = append(domains, fmt.Sprintf("sub%05d.example.com", i))
	}
	if err := database.AddSubdomains(scanID, domains, "test"); err != nil {
		t.Fatalf("AddSubdomains failed: %v", err)
	}
	if err := database.UpdateSubdomainsLiveBulk(scanID, domains[:100]); err != nil {
		t.Fatalf("UpdateSubdomainsLiveBulk failed: %v", err)
	}

	err := database.AddURL(scanID, database.URLRecord{RawURL: "https://example.com/api", StatusCode: 200, ContentType: "application/json", Title: "API Title", Tech: `["Node.js","Express"]`, Source: "test"})
	if err != nil {
		t.Fatalf("failed to insert URL: %v", err)
	}

	q := tui.NewQueryConsoleForTest(nil)
	if err := q.LoadScansHistoryForTest(scanID); err != nil {
		t.Fatalf("LoadScansHistoryForTest failed: %v", err)
	}
	q.SetShowLiveOnlyForTest(false)

	if q.GetSubdomainsTotalCount() != totalSubs {
		t.Errorf("expected subdomainsTotalCount to be %d, got %d", totalSubs, q.GetSubdomainsTotalCount())
	}
	if q.GetFilteredTotalCountForTest(0) != totalSubs {
		t.Errorf("expected filteredTotalCount to be %d (no 50k cap), got %d", totalSubs, q.GetFilteredTotalCountForTest(0))
	}
	if len(q.GetSubdomains()) != 100 {
		t.Errorf("expected active page slice to stay bounded to 100 rows, got %d", len(q.GetSubdomains()))
	}
	if footer := q.FooterText.GetText(true); strings.Contains(footer, "Truncated") {
		t.Errorf("expected no truncation warning in footer, got %q", footer)
	}

	// Jump past the old 50,000 limit to page 500 (items 50001..50050) and inspect item 50001.
	q.SetPageForTest(500)
	if len(q.GetSubdomains()) != 50 {
		t.Fatalf("expected final page past 50,000 rows to contain 50 rows, got %d", len(q.GetSubdomains()))
	}
	if got := q.GetRowLinkForTest(0, 0); got != "sub50001.example.com" {
		t.Errorf("expected row 1 on page 501 to be 'sub50001.example.com', got %q", got)
	}

	// Switch to URLs tab (index 3) and verify Tab 0 memory is released while URLs page loads.
	q.SwitchTabForTest(3)
	if q.GetPageLenForTest(0) != 0 {
		t.Errorf("expected inactive tab 0 slice to be released, got %d rows", q.GetPageLenForTest(0))
	}

	cachedTech := q.GetTechCacheValue("https://example.com/api")
	if cachedTech == "" {
		t.Fatal("expected tech cache to contain entry for URL")
	}

	if cachedTech != "Node.js, Express" {
		t.Errorf("expected techCache string to be 'Node.js, Express', got %q", cachedTech)
	}
}

func TestQueryConsoleClickToCopyAllSixTabs(t *testing.T) {
	scanID, cleanup := setupQueryConsoleTestDB(t)
	defer cleanup()

	// Seed live subdomains, ports, vulns (with and without URL), URLs (including brackets), endpoints, and ROI data.
	if err := database.AddSubdomains(scanID, []string{"api.example.com"}, "subfinder"); err != nil {
		t.Fatalf("AddSubdomains failed: %v", err)
	}
	if err := database.UpdateSubdomainLive(scanID, "api.example.com", true, "192.0.2.10"); err != nil {
		t.Fatalf("UpdateSubdomainLive failed: %v", err)
	}

	if err := database.AddPorts(scanID, []database.Port{
		{Host: "api.example.com", Port: 8443, Protocol: "tcp", Service: "https"},
		{Host: "fd00::1", Port: 443, Protocol: "tcp", Service: "https"},
	}); err != nil {
		t.Fatalf("AddPorts failed: %v", err)
	}
	if err := database.AddSubdomains(scanID, []string{"fd00::1"}, "test"); err != nil {
		t.Fatalf("AddSubdomains ipv6 failed: %v", err)
	}
	if err := database.UpdateSubdomainLive(scanID, "fd00::1", true, "fd00::1"); err != nil {
		t.Fatalf("UpdateSubdomainLive ipv6 failed: %v", err)
	}

	if err := database.AddVulnerability(scanID, database.VulnRecord{
		Host:        "api.example.com",
		URL:         "https://api.example.com/v1/.env",
		TemplateID:  "env-exposure",
		Name:        "Exposed Env File",
		Severity:    "high",
		Description: "Leaks secrets",
		Matcher:     "word",
		Evidence:    "DB_PASS=123",
	}); err != nil {
		t.Fatalf("AddVulnerability with URL failed: %v", err)
	}
	if err := database.AddVulnerability(scanID, database.VulnRecord{
		Host:        "api.example.com",
		TemplateID:  "tls-info",
		Name:        "TLS Finding",
		Severity:    "info",
		Description: "Fallback host only",
	}); err != nil {
		t.Fatalf("AddVulnerability fallback failed: %v", err)
	}

	bracketURL := "https://api.example.com/login?filter[status]=active&next=/admin"
	if err := database.AddURL(scanID, database.URLRecord{RawURL: bracketURL, StatusCode: 200, ContentType: "text/html", Title: "Admin Login", Tech: `["Go"]`, Source: "katana"}); err != nil {
		t.Fatalf("AddURL failed: %v", err)
	}

	if err := database.AddEndpoints(scanID, []database.Endpoint{
		{URL: "https://api.example.com/graphql", Host: "api.example.com", Method: "POST", Source: "jsluice"},
	}); err != nil {
		t.Fatalf("AddEndpoints failed: %v", err)
	}

	var copied []string
	q := tui.NewQueryConsoleForTest(func(text string) error {
		copied = append(copied, text)
		return nil
	})
	if err := q.LoadScansHistoryForTest(scanID); err != nil {
		t.Fatalf("LoadScansHistory failed: %v", err)
	}

	simScreen := tcell.NewSimulationScreen("UTF-8")
	if err := simScreen.Init(); err != nil {
		t.Fatalf("simScreen Init failed: %v", err)
	}
	defer simScreen.Fini()
	simScreen.SetSize(160, 30)

	root := q.BuildRootLayoutForTest()
	root.SetRect(0, 0, 160, 30)
	root.Draw(simScreen)

	expectedByTab := []string{
		"api.example.com",
		"api.example.com:8443",
		"https://api.example.com/v1/.env",
		bracketURL,
		"https://api.example.com/graphql",
		bracketURL,
	}

	for tabIdx, want := range expectedByTab {
		// Click the tab header in TabsText to switch tabs via mouse.
		tabsHandler := q.TabsText.MouseHandler()
		tabsX, tabsY, _, _ := q.TabsText.GetInnerRect()
		bounds := q.GetTabBoundsForTest(tabIdx)
		clickTabX := tabsX + bounds[0] + 1
		tabsHandler(tview.MouseLeftDown, tcell.NewEventMouse(clickTabX, tabsY, tcell.ButtonPrimary, tcell.ModNone), func(p tview.Primitive) {})
		consumed, _ := tabsHandler(tview.MouseLeftClick, tcell.NewEventMouse(clickTabX, tabsY, tcell.ButtonPrimary, tcell.ModNone), func(p tview.Primitive) {})
		if !consumed {
			t.Fatalf("tab %d header click was not consumed", tabIdx)
		}
		if q.ActiveTab != tabIdx {
			t.Fatalf("expected ActiveTab=%d after clicking tab label, got %d", tabIdx, q.ActiveTab)
		}

		root.SetRect(0, 0, 160, 30)
		root.Draw(simScreen)

		table := q.Tables[tabIdx]
		innerX, innerY, _, _ := table.GetInnerRect()
		handler := table.MouseHandler()

		// Clicking header row (row 0 = innerY) must NOT copy.
		beforeHeaderCount := len(copied)
		handler(tview.MouseLeftClick, tcell.NewEventMouse(innerX+2, innerY, tcell.ButtonPrimary, tcell.ModNone), func(p tview.Primitive) {
			q.App.SetFocus(p)
		})
		if len(copied) != beforeHeaderCount {
			t.Fatalf("tab %d: clicking header row unexpectedly copied %v", tabIdx, copied)
		}

		// Clicking empty space below data rows must NOT copy.
		emptyY := innerY + table.GetRowCount() + 1
		handler(tview.MouseLeftClick, tcell.NewEventMouse(innerX+2, emptyY, tcell.ButtonPrimary, tcell.ModNone), func(p tview.Primitive) {
			q.App.SetFocus(p)
		})
		if len(copied) != beforeHeaderCount {
			t.Fatalf("tab %d: clicking empty row space unexpectedly copied %v", tabIdx, copied)
		}

		// Clicking row 1 (innerY + 1) MUST copy the row link and select row 1.
		row1Y := innerY + 1
		consumed, _ = handler(tview.MouseLeftClick, tcell.NewEventMouse(innerX+2, row1Y, tcell.ButtonPrimary, tcell.ModNone), func(p tview.Primitive) {
			q.App.SetFocus(p)
		})
		if !consumed {
			t.Fatalf("tab %d: row 1 click was not consumed", tabIdx)
		}
		if len(copied) != beforeHeaderCount+1 {
			t.Fatalf("tab %d: expected 1 copy call, got %d", tabIdx, len(copied)-beforeHeaderCount)
		}
		if got := copied[len(copied)-1]; got != want {
			t.Errorf("tab %d: copied %q, want %q", tabIdx, got, want)
		}

		footerPlain := q.FooterText.GetText(true)
		if !strings.Contains(footerPlain, "Copied:") {
			t.Errorf("tab %d: expected footer confirmation, got %q", tabIdx, footerPlain)
		}
		if tabIdx == 3 && !strings.Contains(footerPlain, "filter[status]=active") {
			t.Errorf("tab %d: expected escaped brackets in footer, got %q", tabIdx, footerPlain)
		}

		// Rapid click (MouseLeftDoubleClick) MUST also copy and select row 1.
		consumed, _ = handler(tview.MouseLeftDoubleClick, tcell.NewEventMouse(innerX+2, row1Y, tcell.ButtonPrimary, tcell.ModNone), func(p tview.Primitive) {
			q.App.SetFocus(p)
		})
		if !consumed {
			t.Fatalf("tab %d: rapid double click was not consumed", tabIdx)
		}
		if len(copied) != beforeHeaderCount+2 {
			t.Fatalf("tab %d: expected rapid click to copy again, count=%d", tabIdx, len(copied)-beforeHeaderCount)
		}
		if row, _ := table.GetSelection(); row != 1 {
			t.Errorf("tab %d: expected selected row 1 after click, got %d", tabIdx, row)
		}
	}

	// Switch back to Ports and Vulns tabs (since inactive tab memory is released on tab switch)
	// and verify IPv6 host:port formatting on row 2 of Ports tab and host fallback on row 2 of Vulns tab.
	q.SwitchTabForTest(1)
	if got := q.GetRowLinkForTest(1, 1); got != "[fd00::1]:443" {
		t.Errorf("expected IPv6 port link '[fd00::1]:443', got %q", got)
	}
	q.SwitchTabForTest(2)
	if got := q.GetRowLinkForTest(2, 1); got != "api.example.com" {
		t.Errorf("expected vuln fallback host 'api.example.com', got %q", got)
	}
}

func TestQueryConsoleCopyPaginationAndFilter(t *testing.T) {
	scanID, cleanup := setupQueryConsoleTestDB(t)
	defer cleanup()

	urls := []string{
		"https://example.com/01-alpha",
		"https://example.com/02-beta",
		"https://example.com/03-gamma-target",
		"https://example.com/04-delta",
	}
	for _, u := range urls {
		if err := database.AddURL(scanID, database.URLRecord{RawURL: u, StatusCode: 200, ContentType: "text/html", Title: "Page", Tech: `[]`, Source: "katana"}); err != nil {
			t.Fatalf("AddURL %s failed: %v", u, err)
		}
	}
	if err := database.AddSubdomains(scanID, []string{"example.com"}, "test"); err != nil {
		t.Fatalf("AddSubdomains failed: %v", err)
	}
	if err := database.UpdateSubdomainLive(scanID, "example.com", true, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateSubdomainLive failed: %v", err)
	}

	var copied []string
	q := tui.NewQueryConsoleForTest(func(text string) error {
		copied = append(copied, text)
		return nil
	})
	if err := q.LoadScansHistoryForTest(scanID); err != nil {
		t.Fatalf("LoadScansHistory failed: %v", err)
	}
	q.SwitchTabForTest(3)
	q.SetPageSizeForTest(2)
	q.NextPageForTest() // Page 2 -> starts at index 2 ("https://example.com/03-gamma-target")

	q.Tables[3].Select(1, 0)
	q.CopySelectedForTest()
	if len(copied) != 1 || copied[0] != "https://example.com/03-gamma-target" {
		t.Fatalf("expected page 2 row 1 copy to yield 03-gamma-target, got %v", copied)
	}

	// Filter down to "delta" and verify row 1 copies 04-delta.
	q.SetFilterForTest("delta")
	q.Tables[3].Select(1, 0)
	q.CopySelectedForTest()
	if len(copied) != 2 || copied[1] != "https://example.com/04-delta" {
		t.Fatalf("expected filtered row 1 copy to yield 04-delta, got %v", copied)
	}
}

func TestQueryConsoleKeyboardModalAndErrorFeedback(t *testing.T) {
	scanID, cleanup := setupQueryConsoleTestDB(t)
	defer cleanup()

	if err := database.AddSubdomains(scanID, []string{"sub.example.com"}, "subfinder"); err != nil {
		t.Fatalf("AddSubdomains failed: %v", err)
	}
	if err := database.UpdateSubdomainLive(scanID, "sub.example.com", true, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateSubdomainLive failed: %v", err)
	}

	var copied []string
	q := tui.NewQueryConsoleForTest(func(text string) error {
		copied = append(copied, text)
		return nil
	})
	if err := q.LoadScansHistoryForTest(scanID); err != nil {
		t.Fatalf("LoadScansHistory failed: %v", err)
	}

	// Mount root layout so tview.Pages tracks focus just like StartQueryConsole.
	root := q.BuildRootLayoutForTest()
	q.App.SetRoot(root, true)
	q.App.SetFocus(q.Tables[0])
	q.Tables[0].Select(1, 0)
	capture := q.App.GetInputCapture()
	if capture == nil {
		t.Fatal("expected InputCapture to be configured")
	}
	if ev := capture(tcell.NewEventKey(tcell.KeyRune, 'c', tcell.ModNone)); ev != nil {
		t.Fatalf("expected 'c' key to be consumed, got %v", ev)
	}
	if len(copied) != 1 || copied[0] != "sub.example.com" {
		t.Fatalf("expected 'c' key to copy 'sub.example.com', got %v", copied)
	}

	// Open details modal by firing table InputHandler with Enter, then press 'y' and click inside modal.
	q.Tables[0].InputHandler()(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone), func(p tview.Primitive) {
		q.App.SetFocus(p)
	})
	if !q.Pages.HasPage("detail_modal") {
		t.Fatal("expected detail_modal page to open on Enter")
	}
	simScreen := tcell.NewSimulationScreen("UTF-8")
	if err := simScreen.Init(); err != nil {
		t.Fatalf("simScreen Init failed: %v", err)
	}
	defer simScreen.Fini()
	simScreen.SetSize(120, 30)
	root.SetRect(0, 0, 120, 30)
	root.Draw(simScreen)

	_, modalPrim := q.Pages.GetFrontPage()
	modalHandler := modalPrim.InputHandler()
	modalHandler(tcell.NewEventKey(tcell.KeyRune, 'y', tcell.ModNone), func(p tview.Primitive) {
		q.App.SetFocus(p)
	})
	if len(copied) != 2 || copied[1] != "sub.example.com" {
		t.Fatalf("expected 'y' in modal to copy 'sub.example.com', got %v", copied)
	}

	mx, my, mw, mh := modalPrim.GetRect()
	modalMouse := modalPrim.MouseHandler()
	consumed, _ := modalMouse(tview.MouseLeftClick, tcell.NewEventMouse(mx+mw/2, my+mh/2, tcell.ButtonPrimary, tcell.ModNone), func(p tview.Primitive) {
		q.App.SetFocus(p)
	})
	if !consumed {
		t.Fatal("expected click inside detail_modal to be consumed")
	}
	if len(copied) != 3 || copied[2] != "sub.example.com" {
		t.Fatalf("expected click inside modal to copy 'sub.example.com', got %v", copied)
	}

	modalHandler(tcell.NewEventKey(tcell.KeyEscape, 0, tcell.ModNone), func(p tview.Primitive) {
		q.App.SetFocus(p)
	})
	if q.Pages.HasPage("detail_modal") {
		t.Fatal("expected detail_modal to close on Escape")
	}

	// Verify copy error is surfaced cleanly in footer without panic.
	q.SetCopyFuncForTest(func(text string) error {
		return errors.New("clipboard locked")
	})
	q.CopySelectedForTest()
	if got := q.FooterText.GetText(true); !strings.Contains(got, "Copy failed") {
		t.Errorf("expected error feedback in footer, got %q", got)
	}
}

func TestClipboardCommandCandidates(t *testing.T) {
	tests := []struct {
		name      string
		goos      string
		text      string
		env       map[string]string
		available []string
		isWSL     bool
		want      [][]string
	}{
		{
			name:      "darwin pbcopy",
			goos:      "darwin",
			text:      "https://example.com",
			available: []string{"pbcopy"},
			want:      [][]string{{"pbcopy"}},
		},
		{
			name:      "windows ascii prefers clip.exe",
			goos:      "windows",
			text:      "https://example.com/a?b=1",
			available: []string{"clip.exe", "powershell.exe"},
			want: [][]string{
				{"clip.exe"},
				{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; $v = [Console]::In.ReadToEnd(); if ($null -ne $v) { Set-Clipboard -Value $v }"},
			},
		},
		{
			name:      "windows unicode prefers powershell.exe",
			goos:      "windows",
			text:      "https://example.com/?q=こんにちは",
			available: []string{"clip.exe", "powershell.exe"},
			want: [][]string{
				{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; $v = [Console]::In.ReadToEnd(); if ($null -ne $v) { Set-Clipboard -Value $v }"},
				{"clip.exe"},
			},
		},
		{
			name:      "linux wsl prefers windows bridge then wayland/x11",
			goos:      "linux",
			text:      "https://example.com",
			env:       map[string]string{"DISPLAY": ":0"},
			available: []string{"clip.exe", "xclip"},
			isWSL:     true,
			want: [][]string{
				{"clip.exe"},
				{"xclip", "-selection", "clipboard"},
			},
		},
		{
			name:      "linux wayland and x11",
			goos:      "linux",
			text:      "https://example.com",
			env:       map[string]string{"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0"},
			available: []string{"wl-copy", "xclip", "xsel"},
			want: [][]string{
				{"wl-copy"},
				{"xclip", "-selection", "clipboard"},
				{"xsel", "--clipboard", "--input"},
			},
		},
		{
			name:      "linux tmux only",
			goos:      "linux",
			text:      "https://example.com",
			env:       map[string]string{"TMUX": "/tmp/tmux-1000/default,1,0"},
			available: []string{"tmux"},
			want: [][]string{
				{"tmux", "load-buffer", "-w", "-"},
				{"tmux", "load-buffer", "-"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tui.ClipboardCommandNamesForTest(tc.goos, tc.text, tc.env, tc.available, tc.isWSL)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPhase5_TUIModalLockPresetWarningAndCursorInvalidation(t *testing.T) {
	scanID, cleanup := setupQueryConsoleTestDB(t)
	defer cleanup()

	for i := 1; i <= 5; i++ {
		dom := fmt.Sprintf("h%d.example.com", i)
		if err := database.AddSubdomains(scanID, []string{dom}, "subfinder"); err != nil {
			t.Fatal(err)
		}
		if err := database.UpdateSubdomainLive(scanID, dom, true, "1.2.3.4"); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.AddVulnerability(scanID, database.VulnRecord{
		Host:       "h1.example.com",
		URL:        "https://h1.example.com/x",
		TemplateID: "t-crit",
		Name:       "Vuln [tag]",
		Severity:   "critical",
	}); err != nil {
		t.Fatal(err)
	}

	q := tui.NewQueryConsoleForTest(func(string) error { return nil })
	// Missing presetScanID=9999 should warn in footer cleanly while loading scanID.
	if err := q.LoadScansHistoryForTest(9999); err != nil {
		t.Fatalf("LoadScansHistoryForTest: %v", err)
	}
	if !strings.Contains(q.FooterText.GetText(true), "Scan #9999 not found") {
		t.Errorf("expected missing preset warning in footer, got %q", q.FooterText.GetText(true))
	}

	// Navigate to page 2 on tab 0 and populate tab 1 cursor as well, then filter and
	// confirm stale cursors across inactive tabs are cleared while tab 0 binds to the new filter.
	q.SwitchTabForTest(1)
	if err := database.AddPorts(scanID, []database.Port{{Host: "h1.example.com", Port: 80, Protocol: "tcp"}}); err != nil {
		t.Fatal(err)
	}
	q.SetPageSizeForTest(2)
	if cp1 := q.GetPageCursorsForTest(1); cp1.First == nil {
		t.Fatalf("expected tab 1 cursor populated")
	}
	q.SwitchTabForTest(0)
	q.NextPageForTest()
	if cp0 := q.GetPageCursorsForTest(0); cp0.Last == nil || cp0.Last.Str1 == "h1.example.com" {
		t.Fatalf("expected page 2 to record non-h1 cursor on tab 0, got %+v", cp0)
	}
	q.SetFilterForTest("h1")
	if cp1 := q.GetPageCursorsForTest(1); cp1.Last != nil || cp1.First != nil {
		t.Errorf("expected SetFilterForTest to clear inactive tab 1 pageCursors, got %+v", cp1)
	}
	if cp0 := q.GetPageCursorsForTest(0); cp0.First == nil || cp0.First.Str1 != "h1.example.com" {
		t.Errorf("expected tab 0 cursor rebuilt for 'h1' after filter reset, got %+v", cp0.First)
	}
	q.SetFilterForTest("")

	// Verify TabsText non-wrapping & click blocked when detail_modal is open.
	simScreen := tcell.NewSimulationScreen("UTF-8")
	if err := simScreen.Init(); err != nil {
		t.Fatal(err)
	}
	defer simScreen.Fini()
	simScreen.SetSize(140, 30)
	root := q.BuildRootLayoutForTest()
	root.SetRect(0, 0, 140, 30)
	root.Draw(simScreen)

	q.Tables[0].Select(1, 0)
	q.Tables[0].InputHandler()(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone), func(p tview.Primitive) {})
	if !q.Pages.HasPage("detail_modal") {
		t.Fatal("expected detail_modal to open")
	}
	tabsHandler := q.TabsText.MouseHandler()
	tabsX, tabsY, _, _ := q.TabsText.GetInnerRect()
	b := q.GetTabBoundsForTest(2)
	tabsHandler(tview.MouseLeftClick, tcell.NewEventMouse(tabsX+b[0]+1, tabsY, tcell.ButtonPrimary, tcell.ModNone), func(p tview.Primitive) {})
	if q.ActiveTab != 0 {
		t.Errorf("expected tab click ignored while detail_modal is open, ActiveTab=%d", q.ActiveTab)
	}
}
