package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
	"github.com/vishnu303/argus/pkg/database"
)

func tabBaseTitle(tabIndex int) string {
	titles := [6]string{
		"SUBDOMAINS FINDINGS",
		"OPEN PORTS",
		"DISCOVERED VULNERABILITIES",
		"CRAWLED URLS",
		"API ENDPOINTS",
		"TESTING ROI TARGETS",
	}
	if tabIndex < 0 || tabIndex >= len(titles) {
		return "FINDINGS"
	}
	return titles[tabIndex]
}

func (q *QueryConsole) renderLoadingState(tabIndex int) {
	table := q.Tables[tabIndex]
	if table == nil {
		return
	}
	table.Clear()
	table.SetTitle(fmt.Sprintf(" %s (Loading...) ", tabBaseTitle(tabIndex)))
	table.SetCell(0, 0, tview.NewTableCell(" Loading results...").SetTextColor(tcell.GetColor(ColorYellow)).SetSelectable(false))
}

// renderTabTable delegates rendering logic to specific tab helpers.
func (q *QueryConsole) renderTabTable(tabIdx int, table *tview.Table, filter string, start, end, count, totalPages int) {
	switch tabIdx {
	case 0:
		q.renderSubdomainsTable(table, filter, start, end, count, totalPages)
	case 1:
		q.renderPortsTable(table, filter, start, end, count, totalPages)
	case 2:
		q.renderVulnsTable(table, filter, start, end, count, totalPages)
	case 3:
		q.renderURLsTable(table, filter, start, end, count, totalPages)
	case 4:
		q.renderEndpointsTable(table, filter, start, end, count, totalPages)
	case 5:
		q.renderROITable(table, filter, start, end, count, totalPages)
	}
}

// formatTitle returns a structured standard title for findings tables.
func (q *QueryConsole) formatTitle(baseTitle string, tabIdx int, count, totalPages, start, end int, extra string) string {
	if count == 0 {
		if extra != "" {
			return fmt.Sprintf(" %s (0 items, %s) ", baseTitle, extra)
		}
		return fmt.Sprintf(" %s (0 items) ", baseTitle)
	}
	extraStr := ""
	if extra != "" {
		extraStr = ", " + extra
	}
	return fmt.Sprintf(" %s (Page %d/%d, showing %d-%d of %d%s) ", baseTitle, q.currentPage[tabIdx]+1, totalPages, start+1, end, count, extraStr)
}

func (q *QueryConsole) tableExtra(tabIdx int, baseExtra, filter string) string {
	var parts []string
	if baseExtra != "" {
		parts = append(parts, baseExtra)
	}
	if q.sortModes[tabIdx] != "" {
		parts = append(parts, "Sort: "+q.sortLabelForTab(tabIdx))
	}
	if filter != "" {
		parts = append(parts, "Filtered")
	}
	return strings.Join(parts, ", ")
}

func (q *QueryConsole) setTableHeader(table *tview.Table, headers []string, expansionCol int) {
	for col, h := range headers {
		cell := tview.NewTableCell(" " + h + " ").
			SetTextColor(tcell.GetColor(ColorSapphire)).
			SetSelectable(false)
		if col == expansionCol {
			cell.SetExpansion(1)
		}
		table.SetCell(0, col, cell)
	}
}

func (q *QueryConsole) renderSubdomainsTable(table *tview.Table, filter string, start, end, count, totalPages int) {
	q.setTableHeader(table, []string{"DOMAIN", "LIVE", "IP ADDRESS", "SOURCE"}, 0)

	base := "All"
	if q.showLiveOnly {
		base = "Live Only"
	}
	table.SetTitle(q.formatTitle("SUBDOMAINS FINDINGS", 0, count, totalPages, start, end, q.tableExtra(0, base, filter)))

	if count == 0 {
		return
	}

	rowIdx := 1
	for _, s := range q.pageSubdomains {
		liveText := "no"
		liveColor := tcell.GetColor(ColorSubtle)
		if s.IsLive {
			liveText = "yes"
			liveColor = tcell.GetColor(ColorGreen)
		}
		table.SetCell(rowIdx, 0, tview.NewTableCell(" "+tview.Escape(s.Domain)).SetTextColor(tcell.ColorWhite))
		table.SetCell(rowIdx, 1, tview.NewTableCell(" "+liveText).SetTextColor(liveColor).SetAlign(tview.AlignCenter))
		table.SetCell(rowIdx, 2, tview.NewTableCell(" "+tview.Escape(s.IPAddress)).SetTextColor(tcell.GetColor(ColorLavender)))
		table.SetCell(rowIdx, 3, tview.NewTableCell(" "+tview.Escape(s.Source)).SetTextColor(tcell.GetColor(ColorSubtle)))
		rowIdx++
	}
}

func (q *QueryConsole) renderPortsTable(table *tview.Table, filter string, start, end, count, totalPages int) {
	q.setTableHeader(table, []string{"HOST", "PORT", "PROTOCOL", "SERVICE"}, 0)

	table.SetTitle(q.formatTitle("OPEN PORTS", 1, count, totalPages, start, end, q.tableExtra(1, "", filter)))

	if count == 0 {
		return
	}

	rowIdx := 1
	for _, p := range q.pagePorts {
		portStr := fmt.Sprintf("%d", p.Port)
		table.SetCell(rowIdx, 0, tview.NewTableCell(" "+tview.Escape(p.Host)).SetTextColor(tcell.ColorWhite))
		table.SetCell(rowIdx, 1, tview.NewTableCell(" "+portStr).SetTextColor(tcell.GetColor(ColorYellow)).SetAlign(tview.AlignRight))
		table.SetCell(rowIdx, 2, tview.NewTableCell(" "+tview.Escape(p.Protocol)).SetTextColor(tcell.GetColor(ColorBlue)).SetAlign(tview.AlignCenter))
		table.SetCell(rowIdx, 3, tview.NewTableCell(" "+tview.Escape(p.Service)).SetTextColor(tcell.GetColor(ColorGreen)))
		rowIdx++
	}
}

func (q *QueryConsole) renderVulnsTable(table *tview.Table, filter string, start, end, count, totalPages int) {
	q.setTableHeader(table, []string{"SEVERITY", "HOST", "VULNERABILITY NAME", "TEMPLATE"}, 2)

	base := "All Severities"
	if q.vulnSeverityFilter != "" {
		base = strings.ToUpper(q.vulnSeverityFilter)
	}
	table.SetTitle(q.formatTitle("DISCOVERED VULNERABILITIES", 2, count, totalPages, start, end, q.tableExtra(2, base, filter)))

	if count == 0 {
		return
	}

	rowIdx := 1
	for _, v := range q.pageVulns {
		var badge string
		var badgeColor tcell.Color
		switch strings.ToLower(v.Severity) {
		case "critical":
			badge = "CRIT"
			badgeColor = tcell.GetColor(ColorRed)
		case "high":
			badge = "HIGH"
			badgeColor = tcell.GetColor(ColorOrange)
		case "medium":
			badge = "MED"
			badgeColor = tcell.GetColor(ColorYellow)
		case "low":
			badge = "LOW"
			badgeColor = tcell.GetColor(ColorGreen)
		default:
			badge = "INFO"
			badgeColor = tcell.GetColor(ColorBlue)
		}

		table.SetCell(rowIdx, 0, tview.NewTableCell(" "+tview.Escape("["+badge+"]")+" ").SetTextColor(badgeColor).SetAlign(tview.AlignCenter))
		table.SetCell(rowIdx, 1, tview.NewTableCell(" "+tview.Escape(v.Host)).SetTextColor(tcell.GetColor(ColorLavender)))
		table.SetCell(rowIdx, 2, tview.NewTableCell(" "+tview.Escape(v.Name)).SetTextColor(tcell.ColorWhite))
		table.SetCell(rowIdx, 3, tview.NewTableCell(" "+tview.Escape(v.TemplateID)).SetTextColor(tcell.GetColor(ColorSubtle)))
		rowIdx++
	}
}

func (q *QueryConsole) renderURLsTable(table *tview.Table, filter string, start, end, count, totalPages int) {
	q.setTableHeader(table, []string{"STATUS", "SOURCE", "URL", "TITLE", "TECH"}, 2)

	table.SetTitle(q.formatTitle("CRAWLED URLS", 3, count, totalPages, start, end, q.tableExtra(3, "", filter)))

	if count == 0 {
		return
	}

	rowIdx := 1
	for _, u := range q.pageURLs {
		statusStr := fmt.Sprintf("%d", u.StatusCode)
		statusColor := tcell.GetColor(ColorSubtle)
		if u.StatusCode >= 200 && u.StatusCode < 300 {
			statusColor = tcell.GetColor(ColorGreen)
		} else if u.StatusCode >= 300 && u.StatusCode < 400 {
			statusColor = tcell.GetColor(ColorYellow)
		} else if u.StatusCode >= 400 {
			statusColor = tcell.GetColor(ColorRed)
		}

		table.SetCell(rowIdx, 0, tview.NewTableCell(" "+statusStr).SetTextColor(statusColor).SetAlign(tview.AlignCenter))
		table.SetCell(rowIdx, 1, tview.NewTableCell(" "+tview.Escape(u.Source)).SetTextColor(tcell.GetColor(ColorLavender)))
		table.SetCell(rowIdx, 2, tview.NewTableCell(" "+tview.Escape(u.URL)).SetTextColor(tcell.ColorWhite).SetMaxWidth(80))
		table.SetCell(rowIdx, 3, tview.NewTableCell(" "+tview.Escape(u.Title)).SetTextColor(tcell.GetColor(ColorBlue)))

		var techStr string
		if u.Tech != "" {
			var techs []string
			if err := json.Unmarshal([]byte(u.Tech), &techs); err == nil {
				techStr = strings.Join(techs, ", ")
			} else {
				techStr = u.Tech
			}
		}
		table.SetCell(rowIdx, 4, tview.NewTableCell(" "+tview.Escape(techStr)).SetTextColor(tcell.GetColor(ColorGreen)))
		rowIdx++
	}
}

func (q *QueryConsole) renderEndpointsTable(table *tview.Table, filter string, start, end, count, totalPages int) {
	q.setTableHeader(table, []string{"METHOD", "SOURCE", "URL"}, 2)

	table.SetTitle(q.formatTitle("API ENDPOINTS", 4, count, totalPages, start, end, q.tableExtra(4, "", filter)))

	if count == 0 {
		return
	}

	rowIdx := 1
	for _, e := range q.pageEndpoints {
		methodColor := tcell.GetColor(ColorSubtle)
		method := e.Method
		if method == "" {
			method = "GET"
		}
		switch strings.ToUpper(method) {
		case "GET":
			methodColor = tcell.GetColor(ColorGreen)
		case "POST":
			methodColor = tcell.GetColor(ColorYellow)
		case "PUT", "DELETE":
			methodColor = tcell.GetColor(ColorRed)
		}

		table.SetCell(rowIdx, 0, tview.NewTableCell(" "+tview.Escape(method)).SetTextColor(methodColor).SetAlign(tview.AlignCenter))
		table.SetCell(rowIdx, 1, tview.NewTableCell(" "+tview.Escape(e.Source)).SetTextColor(tcell.GetColor(ColorLavender)))
		table.SetCell(rowIdx, 2, tview.NewTableCell(" "+tview.Escape(e.URL)).SetTextColor(tcell.ColorWhite).SetMaxWidth(80))
		rowIdx++
	}
}

func (q *QueryConsole) renderROITable(table *tview.Table, filter string, start, end, count, totalPages int) {
	q.setTableHeader(table, []string{"SCORE", "CONF", "STATUS", "URL", "ATTACK SURFACES"}, 3)

	table.SetTitle(q.formatTitle("TESTING ROI TARGETS", 5, count, totalPages, start, end, q.tableExtra(5, "", filter)))

	if count == 0 {
		return
	}

	rowIdx := 1
	for _, r := range q.pageROI {
		scoreStr := fmt.Sprintf("%d", r.Score)
		statusStr := fmt.Sprintf("%d", r.StatusCode)
		surfaces := strings.Join(r.AttackSurfaces, ", ")

		scoreColor := tcell.GetColor(ColorGreen)
		if r.Score >= 80 {
			scoreColor = tcell.GetColor(ColorRed)
		} else if r.Score >= 40 {
			scoreColor = tcell.GetColor(ColorOrange)
		} else if r.Score >= 20 {
			scoreColor = tcell.GetColor(ColorYellow)
		}

		confColor := tcell.GetColor(ColorSubtle)
		switch strings.ToLower(r.Confidence) {
		case "high":
			confColor = tcell.GetColor(ColorGreen)
		case "medium":
			confColor = tcell.GetColor(ColorYellow)
		}

		statusColor := tcell.GetColor(ColorSubtle)
		if r.StatusCode >= 200 && r.StatusCode < 300 {
			statusColor = tcell.GetColor(ColorGreen)
		} else if r.StatusCode >= 300 && r.StatusCode < 400 {
			statusColor = tcell.GetColor(ColorYellow)
		} else if r.StatusCode >= 400 {
			statusColor = tcell.GetColor(ColorRed)
		}

		table.SetCell(rowIdx, 0, tview.NewTableCell(" "+scoreStr).SetTextColor(scoreColor).SetAlign(tview.AlignRight))
		table.SetCell(rowIdx, 1, tview.NewTableCell(" "+tview.Escape(r.Confidence)).SetTextColor(confColor).SetAlign(tview.AlignCenter))
		table.SetCell(rowIdx, 2, tview.NewTableCell(" "+statusStr).SetTextColor(statusColor).SetAlign(tview.AlignCenter))
		table.SetCell(rowIdx, 3, tview.NewTableCell(" "+tview.Escape(r.URL)).SetTextColor(tcell.ColorWhite).SetMaxWidth(80))
		table.SetCell(rowIdx, 4, tview.NewTableCell(" "+tview.Escape(surfaces)).SetTextColor(tcell.GetColor(ColorGreen)))
		rowIdx++
	}
}

// updateFooter writes contextual instructions and matching statistics to the footer widget.
func (q *QueryConsole) updateFooter(tabIndex int) {
	if q.FooterText == nil {
		return
	}
	q.timerMu.Lock()
	q.statusSeq++
	q.timerMu.Unlock()

	helpKeys := fmt.Sprintf(
		" [%s]1-6/%s[-] Tabs  |  [%s]/[-] Filter  |  [%s],/./</> /g/G/:[-] Page  |  [%s]O[-] Sort: %s  |  [%s]E[-] Export  |  [%s]C/Click[-] Copy  |  [%s]R[-] Reload  |  [%s]Q[-] Exit",
		ColorActive, tview.Escape("[/]"), ColorActive, ColorActive, ColorActive, tview.Escape(q.sortLabelForTab(tabIndex)), ColorActive, ColorActive, ColorActive, ColorActive,
	)

	statusStr := "Off"
	if q.showLiveOnly {
		statusStr = "On"
	}
	helpKeys += fmt.Sprintf("  |  [%s]L[-] Live: %s", ColorActive, statusStr)

	if tabIndex == 2 {
		vulnStatusStr := "All"
		if q.vulnSeverityFilter != "" {
			vulnStatusStr = strings.ToUpper(q.vulnSeverityFilter)
		}
		helpKeys += fmt.Sprintf("  |  [%s]S[-] Sev: %s", ColorActive, vulnStatusStr)
	}

	q.FooterText.SetText(helpKeys)
}

func (q *QueryConsole) setFooterStatus(msg string) {
	if q.FooterText != nil {
		q.FooterText.SetText(msg)
		q.scheduleFooterRestore()
	}
}

func buildDetailsModalText(body, statusLine string, hasLink bool) string {
	var sb strings.Builder
	sb.WriteString(body)
	sb.WriteString(fmt.Sprintf("\n\n[%s]────────────────────────────────────────────────────────────────────────────────[-]\n", ColorBorder))
	if hasLink {
		sb.WriteString(fmt.Sprintf(" [%s]Close:[-] %s  |  [%s]Copy Link:[-] %s  |  [%s]Scroll:[-] %s",
			ColorActive, tview.Escape("[ESC/ENTER]"),
			ColorActive, tview.Escape("[C/Y/Click]"),
			ColorActive, tview.Escape("[Up/Down, PgUp/PgDn]")))
	} else {
		sb.WriteString(fmt.Sprintf(" [%s]Close:[-] %s  |  [%s]Scroll:[-] %s",
			ColorActive, tview.Escape("[ESC/ENTER]"),
			ColorActive, tview.Escape("[Up/Down, PgUp/PgDn]")))
	}
	if statusLine != "" {
		sb.WriteString("\n" + statusLine)
	}
	return sb.String()
}

func (q *QueryConsole) getDetailsContent(tabIndex, dataIndex int) (string, string) {
	switch tabIndex {
	case 0:
		return q.getSubdomainDetailsText(dataIndex)
	case 1:
		return q.getPortDetailsText(dataIndex)
	case 2:
		return q.getVulnDetailsText(dataIndex)
	case 3:
		return q.getURLDetailsText(dataIndex)
	case 4:
		return q.getEndpointDetailsText(dataIndex)
	case 5:
		return q.getROIDetailsText(dataIndex)
	default:
		return "", ""
	}
}

func (q *QueryConsole) attachDetailsModalHandlers(view *tview.TextView, tabIndex int, text, link string) {
	copyInModal := func() {
		if link == "" {
			return
		}
		if q.copyFunc == nil && q.App != nil && q.appRunning.Load() {
			pending := fmt.Sprintf(" [%s::b]Copying...[-] %s", ColorYellow, tview.Escape(truncateText(link, 60)))
			q.setFooterStatus(pending)
			view.SetText(buildDetailsModalText(text, pending, true))
			q.runAsyncCopy(link, func(statusLine string) {
				if q.Pages.HasPage("detail_modal") {
					view.SetText(buildDetailsModalText(text, statusLine, true))
				}
			})
			return
		}
		statusLine := q.copyAndFormatStatus(link)
		view.SetText(buildDetailsModalText(text, statusLine, true))
	}

	view.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		if event.Key() == tcell.KeyEscape || event.Key() == tcell.KeyEnter {
			q.Pages.RemovePage("detail_modal")
			if q.App != nil && q.Tables[tabIndex] != nil {
				q.App.SetFocus(q.Tables[tabIndex])
			}
			return nil
		}
		switch event.Rune() {
		case 'c', 'C', 'y', 'Y':
			copyInModal()
			return nil
		}
		return event
	})

	view.SetMouseCapture(func(action tview.MouseAction, event *tcell.EventMouse) (tview.MouseAction, *tcell.EventMouse) {
		if event == nil || (action != tview.MouseLeftClick && action != tview.MouseLeftDoubleClick) {
			return action, event
		}
		x, y := event.Position()
		if view.InInnerRect(x, y) && link != "" {
			copyInModal()
			return tview.MouseConsumed, nil
		}
		return action, event
	})
}

// showDetailsPopup opens detailed overlay modal cards.
func (q *QueryConsole) showDetailsPopup(tabIndex int, dataIndex int) {
	title, text := q.getDetailsContent(tabIndex, dataIndex)
	if title == "" || text == "" {
		return
	}

	link := q.getRowLink(tabIndex, dataIndex)

	view := tview.NewTextView().
		SetDynamicColors(true).
		SetWrap(true).
		SetText(buildDetailsModalText(text, "", link != ""))

	view.SetBorder(true).
		SetTitle(tview.Escape(title)).
		SetTitleColor(tcell.GetColor(ColorSapphire)).
		SetBorderColor(tcell.GetColor(ColorActive))

	q.attachDetailsModalHandlers(view, tabIndex, text, link)

	modal := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(nil, 0, 1, false).
		AddItem(tview.NewFlex().
			SetDirection(tview.FlexColumn).
			AddItem(nil, 0, 1, false).
			AddItem(view, 80, 1, true).
			AddItem(nil, 0, 1, false), 22, 1, true).
		AddItem(nil, 0, 1, false)

	q.Pages.AddPage("detail_modal", modal, true, true)
	if q.App != nil {
		q.App.SetFocus(view)
	}
}

func (q *QueryConsole) getSubdomainDetailsText(dataIndex int) (string, string) {
	if dataIndex < 0 || dataIndex >= len(q.pageSubdomains) {
		return "", ""
	}
	s := q.pageSubdomains[dataIndex]
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("[%s::b]Domain Context:[-]\n\n", ColorLavender))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Hostname:", tview.Escape(s.Domain)))
	sb.WriteString(fmt.Sprintf("  %-16s %t\n", "Resolving (Live):", s.IsLive))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "IP Address:", tview.Escape(s.IPAddress)))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Discovery Tool:", tview.Escape(s.Source)))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Recorded At:", s.CreatedAt.Format("2006-01-02 15:04:05")))
	return " SUBDOMAIN DETAILS ", sb.String()
}

func (q *QueryConsole) getPortDetailsText(dataIndex int) (string, string) {
	if dataIndex < 0 || dataIndex >= len(q.pagePorts) {
		return "", ""
	}
	p := q.pagePorts[dataIndex]
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("[%s::b]Open Port Context:[-]\n\n", ColorLavender))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "IP/Host:", tview.Escape(p.Host)))
	sb.WriteString(fmt.Sprintf("  %-16s %d/%s\n", "Port Service:", p.Port, tview.Escape(p.Protocol)))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Declared Protocol:", tview.Escape(p.Service)))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Recorded At:", p.CreatedAt.Format("2006-01-02 15:04:05")))
	return " PORT DETAILS ", sb.String()
}

func (q *QueryConsole) getVulnDetailsText(dataIndex int) (string, string) {
	if dataIndex < 0 || dataIndex >= len(q.pageVulns) {
		return "", ""
	}
	v := q.pageVulns[dataIndex]
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("[%s::b]Discovery Finding:[-]\n\n", ColorRed))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Target Name:", tview.Escape(v.Name)))
	sb.WriteString(fmt.Sprintf("  %-16s [%s::b]%s[-]\n", "Severity Rating:", ColorRed, tview.Escape(strings.ToUpper(v.Severity))))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Target IP/Host:", tview.Escape(v.Host)))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Trigger URL:", tview.Escape(v.URL)))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Nuclei Template:", tview.Escape(v.TemplateID)))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n\n", "Trigger Time:", v.CreatedAt.Format("2006-01-02 15:04:05")))

	if v.Description != "" {
		sb.WriteString(fmt.Sprintf("[%s::b]Description:[-]\n  %s\n\n", ColorSapphire, tview.Escape(v.Description)))
	}
	if v.Matcher != "" {
		sb.WriteString(fmt.Sprintf("[%s::b]Trigger Matcher:[-]\n  %s\n\n", ColorSapphire, tview.Escape(v.Matcher)))
	}
	if v.Evidence != "" {
		sb.WriteString(fmt.Sprintf("[%s::b]Matcher Evidence / Response Extract:[-]\n  %s\n", ColorSapphire, tview.Escape(v.Evidence)))
	}
	return " VULNERABILITY DETAILS ", sb.String()
}

func (q *QueryConsole) getURLDetailsText(dataIndex int) (string, string) {
	if dataIndex < 0 || dataIndex >= len(q.pageURLs) {
		return "", ""
	}
	u := q.pageURLs[dataIndex]
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("[%s::b]Web Resource details:[-]\n\n", ColorLavender))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Complete URL:", tview.Escape(u.URL)))
	sb.WriteString(fmt.Sprintf("  %-16s %d\n", "HTTP Response:", u.StatusCode))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Content Type:", tview.Escape(u.ContentType)))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Page Title:", tview.Escape(u.Title)))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Scraped Sources:", tview.Escape(u.Source)))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n\n", "Scraped At:", u.CreatedAt.Format("2006-01-02 15:04:05")))

	var techs []string
	if err := json.Unmarshal([]byte(u.Tech), &techs); err == nil && len(techs) > 0 {
		sb.WriteString(fmt.Sprintf("[%s::b]Fingerprinted Stack:[-]\n", ColorSapphire))
		for _, t := range techs {
			sb.WriteString(fmt.Sprintf("  • %s\n", tview.Escape(t)))
		}
	} else if u.Tech != "" {
		sb.WriteString(fmt.Sprintf("[%s::b]Fingerprinted Stack:[-]\n  %s\n", ColorSapphire, tview.Escape(u.Tech)))
	}
	return " URL DETAILS ", sb.String()
}

func (q *QueryConsole) getEndpointDetailsText(dataIndex int) (string, string) {
	if dataIndex < 0 || dataIndex >= len(q.pageEndpoints) {
		return "", ""
	}
	e := q.pageEndpoints[dataIndex]
	method := e.Method
	if method == "" {
		method = "GET (Default)"
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("[%s::b]Endpoint Context:[-]\n\n", ColorLavender))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Discovered URL:", tview.Escape(e.URL)))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "HTTP Method:", tview.Escape(method)))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Parser Source:", tview.Escape(e.Source)))
	sb.WriteString(fmt.Sprintf("  %-16s %s\n", "Recorded At:", e.CreatedAt.Format("2006-01-02 15:04:05")))
	return " API ENDPOINT DETAILS ", sb.String()
}

func (q *QueryConsole) getROIDetailsText(dataIndex int) (string, string) {
	if dataIndex < 0 || dataIndex >= len(q.pageROI) {
		return "", ""
	}
	r := q.pageROI[dataIndex]
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("[%s::b]ROI Target Ranking:[-]\n\n", ColorLavender))
	sb.WriteString(fmt.Sprintf("  %-18s %s\n", "Target URL:", tview.Escape(r.URL)))
	sb.WriteString(fmt.Sprintf("  %-18s %d\n", "Raw ROI Score:", r.Score))
	sb.WriteString(fmt.Sprintf("  %-18s %d/100\n", "Normalized Score:", r.NormalizedScore))
	sb.WriteString(fmt.Sprintf("  %-18s %s\n", "Confidence Tier:", tview.Escape(r.Confidence)))
	sb.WriteString(fmt.Sprintf("  %-18s %d\n", "HTTP Response:", r.StatusCode))
	if len(r.Tech) > 0 {
		sb.WriteString(fmt.Sprintf("  %-18s %s\n", "Tech Stack:", tview.Escape(strings.Join(r.Tech, ", "))))
	}
	if len(r.AttackSurfaces) > 0 {
		sb.WriteString(fmt.Sprintf("  %-18s %s\n", "Attack Surfaces:", tview.Escape(strings.Join(r.AttackSurfaces, ", "))))
	}
	sb.WriteString("\n")

	if len(r.Reasons) > 0 {
		sb.WriteString(fmt.Sprintf("[%s::b]ROI Point Rationale:[-]\n", ColorSapphire))
		for _, reason := range r.Reasons {
			sb.WriteString(fmt.Sprintf("  %s\n", tview.Escape(reason)))
		}
	}
	return " ROI RATING DETAILS ", sb.String()
}

func (q *QueryConsole) attachTableClickHandler(tabIdx int, table *tview.Table) {
	if table == nil {
		return
	}
	table.SetMouseCapture(func(action tview.MouseAction, event *tcell.EventMouse) (tview.MouseAction, *tcell.EventMouse) {
		if event == nil || (action != tview.MouseLeftClick && action != tview.MouseLeftDoubleClick) {
			return action, event
		}
		x, y := event.Position()
		if !table.InInnerRect(x, y) {
			return action, event
		}
		row, _ := table.CellAt(x, y)
		if row > 0 {
			q.copyRowLink(tabIdx, row-1)
			if action == tview.MouseLeftDoubleClick {
				return tview.MouseLeftClick, event
			}
		}
		return action, event
	})
}

func formatPortLink(p database.Port) string {
	return database.FormatPortTarget(p)
}

func (q *QueryConsole) getRowLink(tabIndex int, dataIndex int) string {
	if dataIndex < 0 {
		return ""
	}

	switch tabIndex {
	case 0:
		if dataIndex >= len(q.pageSubdomains) {
			return ""
		}
		return strings.TrimSpace(q.pageSubdomains[dataIndex].Domain)
	case 1:
		if dataIndex >= len(q.pagePorts) {
			return ""
		}
		return formatPortLink(q.pagePorts[dataIndex])
	case 2:
		if dataIndex >= len(q.pageVulns) {
			return ""
		}
		v := q.pageVulns[dataIndex]
		if u := strings.TrimSpace(v.URL); u != "" {
			return u
		}
		return strings.TrimSpace(v.Host)
	case 3:
		if dataIndex >= len(q.pageURLs) {
			return ""
		}
		return strings.TrimSpace(q.pageURLs[dataIndex].URL)
	case 4:
		if dataIndex >= len(q.pageEndpoints) {
			return ""
		}
		return strings.TrimSpace(q.pageEndpoints[dataIndex].URL)
	case 5:
		if dataIndex >= len(q.pageROI) {
			return ""
		}
		return strings.TrimSpace(q.pageROI[dataIndex].URL)
	default:
		return ""
	}
}

func (q *QueryConsole) copySelectedRowLink() {
	if q.ActiveTab < 0 || q.ActiveTab >= len(q.Tables) {
		return
	}
	table := q.Tables[q.ActiveTab]
	if table == nil {
		return
	}
	row, _ := table.GetSelection()
	if row <= 0 {
		return
	}
	q.copyRowLink(q.ActiveTab, row-1)
}

func (q *QueryConsole) copyRowLink(tabIndex int, dataIndex int) {
	link := q.getRowLink(tabIndex, dataIndex)
	if link == "" {
		return
	}
	if q.copyFunc == nil && q.App != nil && q.appRunning.Load() {
		q.setFooterStatus(fmt.Sprintf(" [%s::b]Copying...[-] %s", ColorYellow, tview.Escape(truncateText(link, 60))))
		q.runAsyncCopy(link, nil)
		return
	}
	q.copyAndFormatStatus(link)
}

func (q *QueryConsole) runAsyncCopy(link string, onDone func(statusMsg string)) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		sysErr := copyToSystemClipboard(ctx, link)
		cancel()
		usedOSC52 := q.queueOSC52(link)
		msg := buildCopyStatusMsg(link, sysErr, usedOSC52)
		if !q.appRunning.Load() || q.App == nil {
			return
		}
		q.App.QueueUpdateDraw(func() {
			if !q.appRunning.Load() {
				return
			}
			q.setFooterStatus(msg)
			if onDone != nil {
				onDone(msg)
			}
		})
	}()
}

func buildCopyStatusMsg(link string, sysErr error, usedOSC52 bool) string {
	preview := tview.Escape(truncateText(link, 80))
	switch {
	case sysErr == nil:
		return fmt.Sprintf(" [%s::b]✓ Copied:[-] %s", ColorGreen, preview)
	case usedOSC52:
		return fmt.Sprintf(" [%s::b]✓ Copied (OSC 52):[-] %s", ColorGreen, preview)
	default:
		return fmt.Sprintf(" [%s::b]✗ Copy failed (%s):[-] %s", ColorRed, tview.Escape(sysErr.Error()), preview)
	}
}

func (q *QueryConsole) copyAndFormatStatus(link string) string {
	var sysErr error
	var usedOSC52 bool

	if q.copyFunc != nil {
		sysErr = q.copyFunc(link)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		sysErr = copyToSystemClipboard(ctx, link)
		cancel()
		usedOSC52 = q.queueOSC52(link)
	}

	msg := buildCopyStatusMsg(link, sysErr, usedOSC52)
	q.setFooterStatus(msg)
	return msg
}

func (q *QueryConsole) queueOSC52(text string) bool {
	if text == "" {
		return false
	}
	q.oscMu.Lock()
	defer q.oscMu.Unlock()
	if q.screen == nil {
		return false
	}
	if _, isSim := q.screen.(tcell.SimulationScreen); !isSim {
		if runtime.GOOS == "windows" || strings.Contains(strings.ToLower(os.Getenv("TERM")), "linux") {
			return false
		}
	}
	q.pendingOSC52 = text
	return true
}

func (q *QueryConsole) scheduleFooterRestore() {
	if !q.appRunning.Load() || q.App == nil {
		return
	}
	q.timerMu.Lock()
	defer q.timerMu.Unlock()
	if q.statusTimer != nil {
		q.statusTimer.Stop()
	}
	q.statusSeq++
	seq := q.statusSeq
	q.statusTimer = time.AfterFunc(3*time.Second, func() {
		if !q.appRunning.Load() || q.App == nil {
			return
		}
		q.App.QueueUpdateDraw(func() {
			q.timerMu.Lock()
			sameSeq := q.statusSeq == seq
			q.timerMu.Unlock()
			if !sameSeq || !q.appRunning.Load() {
				return
			}
			q.updateFooter(q.ActiveTab)
		})
	})
}
