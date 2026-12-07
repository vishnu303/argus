package report

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	htmltemplate "html/template"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/template"
	"time"

	"github.com/vishnu303/argus/pkg/database"
)

// ReportFormat represents the output format
type ReportFormat string

const (
	FormatMarkdown ReportFormat = "markdown"
	FormatJSON     ReportFormat = "json"
	FormatHTML     ReportFormat = "html"
	FormatText     ReportFormat = "text"
)

// ExtensionFor returns the file extension (including the dot) for a given
// report format string. Defaults to ".md" for unrecognised formats.
func ExtensionFor(format string) string {
	switch ReportFormat(format) {
	case FormatMarkdown:
		return ".md"
	case FormatJSON:
		return ".json"
	case FormatHTML:
		return ".html"
	case FormatText:
		return ".txt"
	default:
		return ".md"
	}
}

// JSSecretFinding represents a JS secret/pattern match included in scan reports.
type JSSecretFinding struct {
	URL      string `json:"url"`
	Pattern  string `json:"pattern"`
	Status   string `json:"status"`
	Evidence string `json:"evidence,omitempty"`
}

// TLSHygieneIssue represents TLS certificate or HTTP security header issues per host.
type TLSHygieneIssue struct {
	Host                string `json:"host"`
	BaseURL             string `json:"base_url,omitempty"`
	SSLExpired          bool   `json:"ssl_expired,omitempty"`
	SSLSelfSigned       bool   `json:"ssl_self_signed,omitempty"`
	SSLMismatch         bool   `json:"ssl_mismatch,omitempty"`
	WeakTLS             bool   `json:"weak_tls,omitempty"`
	CORSWildcard        bool   `json:"cors_wildcard,omitempty"`
	HasInsecureCookies  bool   `json:"has_insecure_cookies,omitempty"`
	HasDangerousMethods bool   `json:"has_dangerous_methods,omitempty"`
	Summary             string `json:"summary"`
}

// Report represents a scan report
type Report struct {
	Scan            *database.Scan           `json:"scan"`
	Stats           *database.ScanStats      `json:"stats"`
	Subdomains      []database.Subdomain     `json:"subdomains"`
	LiveSubdomains  []database.Subdomain     `json:"live_subdomains"`
	Ports           []database.Port          `json:"ports"`
	URLs            []database.URL           `json:"urls"`
	TopTargets      []database.URLROI        `json:"top_targets"`
	Vulnerabilities []database.Vulnerability `json:"vulnerabilities"`
	Endpoints       []database.Endpoint      `json:"endpoints"`
	JSSecrets       []JSSecretFinding        `json:"js_secrets,omitempty"`
	TLSIssues       []TLSHygieneIssue        `json:"tls_issues,omitempty"`
	GeneratedAt     time.Time                `json:"generated_at"`
}

// Global template definitions parsed at initialization
var (
	markdownTemplate *template.Template
	htmlTemplate     *htmltemplate.Template
)

const markdownTemplateStr = `# Argus Scan Report

## Scan Information

| Field | Value |
|-------|-------|
| **Target** | {{.Scan.Target | mdCell}} |
| **Scan ID** | {{.Scan.ID}} |
| **Type** | {{.Scan.Type | mdCell}} |
| **Status** | {{.Scan.Status | mdCell}} |
| **Started** | {{.Scan.StartedAt.Format "2006-01-02 15:04:05"}} |
{{if .Scan.CompletedAt}}| **Completed** | {{.Scan.CompletedAt.Format "2006-01-02 15:04:05"}} |{{end}}
| **Results Directory** | {{.Scan.ResultDir | mdCell}} |

---

## Summary

| Metric | Count |
|--------|-------|
| **Total Subdomains** | {{.Stats.TotalSubdomains}} |
| **Live Subdomains** | {{.Stats.LiveSubdomains}} |
| **Open Ports** | {{.Stats.TotalPorts}} |
| **URLs Discovered** | {{.Stats.TotalURLs}} |
| **Endpoints Found** | {{.Stats.TotalEndpoints}} |

### Vulnerabilities by Severity

| Severity | Count |
|----------|-------|
{{range $sev, $count := .Stats.Vulnerabilities}}| **{{$sev | ToUpper | mdCell}}** | {{$count}} |
{{end}}

---

## Vulnerabilities

{{if .Vulnerabilities}}
{{range .Vulnerabilities}}
### {{.Severity | ToUpper}}: {{.Name}}

- **Host:** {{.Host}}
{{if .URL}}- **URL:** {{.URL}}{{end}}
{{if .TemplateID}}- **Template:** {{.TemplateID}}{{end}}
{{if .Description}}- **Description:** {{.Description}}{{end}}
{{if .Evidence}}
**Evidence:**
{{.Evidence | mdFenceBlock}}
{{end}}

---
{{end}}
{{else}}
No vulnerabilities found.
{{end}}

## Live Subdomains ({{len .LiveSubdomains}})

{{if .LiveSubdomains}}
| Domain | IP Address | Source |
|--------|------------|--------|
{{range .LiveSubdomains}}| {{.Domain | mdCell}} | {{.IPAddress | mdCell}} | {{.Source | mdCell}} |
{{end}}
{{else}}
No live subdomains found.
{{end}}

---

## Open Ports ({{len .Ports}})

{{if .Ports}}
| Host | Port | Protocol | Service |
|------|------|----------|---------|
{{range .Ports}}| {{.Host | mdCell}} | {{.Port}} | {{.Protocol | mdCell}} | {{.Service | mdCell}} |
{{end}}
{{else}}
No open ports found.
{{end}}

---

## URLs ({{len .URLs}})

{{if .URLs}}
| URL | Status | Title |
|-----|--------|-------|
{{range .URLs}}| {{.URL | mdCell}} | {{.StatusCode}} | {{.Title | mdCell}} |
{{end}}
{{else}}
No URLs discovered.
{{end}}

---

## Top ROI Targets ({{len .TopTargets}})

{{if .TopTargets}}
| Score | URL | Why |
|-------|-----|-----|
{{range .TopTargets}}| {{.Score}} | {{.URL | mdCell}} | {{joinReasons .Reasons | mdCell}} |
{{end}}
{{else}}
No ROI targets available.
{{end}}

---

## Endpoints ({{len .Endpoints}})

{{if .Endpoints}}
| Endpoint | Method | Source |
|----------|--------|--------|
{{range .Endpoints}}| {{.URL | mdCell}} | {{.Method | mdCell}} | {{.Source | mdCell}} |
{{end}}
{{else}}
No endpoints found.
{{end}}
{{if .JSSecrets}}

---

## JS Secrets & Sensitive Matches ({{len .JSSecrets}})

| URL | Pattern | Status | Evidence |
|-----|---------|--------|----------|
{{range .JSSecrets}}| {{.URL | mdCell}} | {{.Pattern | mdCell}} | {{.Status | mdCell}} | {{.Evidence | mdCell}} |
{{end}}
{{end}}
{{if .TLSIssues}}

---

## TLS & Header Hygiene ({{len .TLSIssues}})

| Host | Issues | Base URL |
|------|--------|----------|
{{range .TLSIssues}}| {{.Host | mdCell}} | {{.Summary | mdCell}} | {{.BaseURL | mdCell}} |
{{end}}
{{end}}

---

*Report generated by Argus on {{.GeneratedAt.Format "2006-01-02 15:04:05"}}*
`

const htmlTemplateStr = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Argus Scan Report - {{.Scan.Target}}</title>
    <style>
        :root {
            --bg: #0d1117;
            --card-bg: #161b22;
            --border: #30363d;
            --text: #c9d1d9;
            --text-muted: #8b949e;
            --critical: #f85149;
            --high: #f0883e;
            --medium: #d29922;
            --low: #3fb950;
            --info: #58a6ff;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { 
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: var(--bg);
            color: var(--text);
            line-height: 1.6;
            padding: 2rem;
        }
        .container { max-width: 1200px; margin: 0 auto; }
        h1, h2, h3 { color: #fff; margin-bottom: 1rem; }
        h1 { font-size: 2rem; border-bottom: 1px solid var(--border); padding-bottom: 1rem; }
        h2 { font-size: 1.5rem; margin-top: 2rem; }
        .card {
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 1rem;
            margin: 1rem 0;
        }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 1rem;
            margin: 1rem 0;
        }
        .stat-card {
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 1rem;
            text-align: center;
        }
        .stat-value { font-size: 2rem; font-weight: bold; color: var(--info); }
        .stat-label { color: var(--text-muted); font-size: 0.875rem; }
        table { width: 100%; border-collapse: collapse; margin: 1rem 0; }
        th, td { 
            padding: 0.75rem; 
            text-align: left; 
            border-bottom: 1px solid var(--border); 
        }
        th { background: var(--card-bg); color: #fff; }
        tr:hover { background: rgba(56, 139, 253, 0.1); }
        .severity { 
            padding: 0.25rem 0.5rem; 
            border-radius: 4px; 
            font-weight: bold;
            text-transform: uppercase;
            font-size: 0.75rem;
        }
        .severity-critical { background: var(--critical); color: #fff; }
        .severity-high { background: var(--high); color: #fff; }
        .severity-medium { background: var(--medium); color: #000; }
        .severity-low { background: var(--low); color: #000; }
        .severity-info { background: var(--info); color: #fff; }
        .vuln-card {
            border-left: 4px solid var(--border);
            padding-left: 1rem;
            margin: 1rem 0;
        }
        .vuln-card.critical { border-color: var(--critical); }
        .vuln-card.high { border-color: var(--high); }
        .vuln-card.medium { border-color: var(--medium); }
        .vuln-card.low { border-color: var(--low); }
        .evidence { 
            background: #000; 
            padding: 1rem; 
            border-radius: 4px; 
            overflow-x: auto;
            font-family: monospace;
            font-size: 0.875rem;
        }
        .footer { 
            margin-top: 2rem; 
            padding-top: 1rem; 
            border-top: 1px solid var(--border);
            color: var(--text-muted);
            text-align: center;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>Argus Scan Report</h1>
        
        <div class="card">
            <h3>Scan Information</h3>
            <table>
                <tr><td><strong>Target</strong></td><td>{{.Scan.Target}}</td></tr>
                <tr><td><strong>Scan ID</strong></td><td>{{.Scan.ID}}</td></tr>
                <tr><td><strong>Type</strong></td><td>{{.Scan.Type}}</td></tr>
                <tr><td><strong>Status</strong></td><td>{{.Scan.Status}}</td></tr>
                <tr><td><strong>Started</strong></td><td>{{.Scan.StartedAt.Format "2006-01-02 15:04:05"}}</td></tr>
                {{if .Scan.CompletedAt}}<tr><td><strong>Completed</strong></td><td>{{.Scan.CompletedAt.Format "2006-01-02 15:04:05"}}</td></tr>{{end}}
            </table>
        </div>

        <h2>Summary</h2>
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-value">{{.Stats.TotalSubdomains}}</div>
                <div class="stat-label">Subdomains</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{.Stats.LiveSubdomains}}</div>
                <div class="stat-label">Live</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{.Stats.TotalPorts}}</div>
                <div class="stat-label">Ports</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{.Stats.TotalURLs}}</div>
                <div class="stat-label">URLs</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{.Stats.TotalEndpoints}}</div>
                <div class="stat-label">Endpoints</div>
            </div>
        </div>

        {{if .Vulnerabilities}}
        <h2>Vulnerabilities ({{len .Vulnerabilities}})</h2>
        {{range .Vulnerabilities}}
        <div class="vuln-card {{.Severity}}">
            <h3><span class="severity severity-{{.Severity}}">{{.Severity}}</span> {{.Name}}</h3>
            <p><strong>Host:</strong> {{.Host}}</p>
            {{if .URL}}<p><strong>URL:</strong> {{.URL}}</p>{{end}}
            {{if .TemplateID}}<p><strong>Template:</strong> {{.TemplateID}}</p>{{end}}
            {{if .Description}}<p>{{.Description}}</p>{{end}}
            {{if .Evidence}}<div class="evidence">{{.Evidence}}</div>{{end}}
        </div>
        {{end}}
        {{end}}

        <h2>Live Subdomains ({{len .LiveSubdomains}})</h2>
        {{if .LiveSubdomains}}
        <table>
            <thead><tr><th>Domain</th><th>IP Address</th><th>Source</th></tr></thead>
            <tbody>
            {{range .LiveSubdomains}}
            <tr><td>{{.Domain}}</td><td>{{.IPAddress}}</td><td>{{.Source}}</td></tr>
            {{end}}
            </tbody>
        </table>
        {{else}}
        <p>No live subdomains found.</p>
        {{end}}

        <h2>Top ROI Targets ({{len .TopTargets}})</h2>
        {{if .TopTargets}}
        <table>
            <thead><tr><th>Score</th><th>URL</th><th>Why</th></tr></thead>
            <tbody>
            {{range .TopTargets}}
            <tr><td>{{.Score}}</td><td>{{.URL}}</td><td>{{joinReasons .Reasons}}</td></tr>
            {{end}}
            </tbody>
        </table>
        {{else}}
        <p>No ROI targets available.</p>
        {{end}}

        <h2>Open Ports ({{len .Ports}})</h2>
        {{if .Ports}}
        <table>
            <thead><tr><th>Host</th><th>Port</th><th>Protocol</th><th>Service</th></tr></thead>
            <tbody>
            {{range .Ports}}
            <tr><td>{{.Host}}</td><td>{{.Port}}</td><td>{{.Protocol}}</td><td>{{.Service}}</td></tr>
            {{end}}
            </tbody>
        </table>
        {{else}}
        <p>No open ports found.</p>
        {{end}}

        {{if .URLs}}
        <h2>URLs ({{len .URLs}})</h2>
        <table>
            <thead><tr><th>URL</th><th>Status</th><th>Title</th></tr></thead>
            <tbody>
            {{range .URLs}}
            <tr><td>{{.URL}}</td><td>{{.StatusCode}}</td><td>{{.Title}}</td></tr>
            {{end}}
            </tbody>
        </table>
        {{end}}

        {{if .Endpoints}}
        <h2>Endpoints ({{len .Endpoints}})</h2>
        <table>
            <thead><tr><th>Endpoint</th><th>Method</th><th>Source</th></tr></thead>
            <tbody>
            {{range .Endpoints}}
            <tr><td>{{.URL}}</td><td>{{.Method}}</td><td>{{.Source}}</td></tr>
            {{end}}
            </tbody>
        </table>
        {{end}}

        {{if .JSSecrets}}
        <h2>JS Secrets &amp; Sensitive Matches ({{len .JSSecrets}})</h2>
        <table>
            <thead><tr><th>URL</th><th>Pattern</th><th>Status</th><th>Evidence</th></tr></thead>
            <tbody>
            {{range .JSSecrets}}
            <tr><td>{{.URL}}</td><td>{{.Pattern}}</td><td>{{.Status}}</td><td>{{.Evidence}}</td></tr>
            {{end}}
            </tbody>
        </table>
        {{end}}

        {{if .TLSIssues}}
        <h2>TLS &amp; Header Hygiene ({{len .TLSIssues}})</h2>
        <table>
            <thead><tr><th>Host</th><th>Issues</th><th>Base URL</th></tr></thead>
            <tbody>
            {{range .TLSIssues}}
            <tr><td>{{.Host}}</td><td>{{.Summary}}</td><td>{{.BaseURL}}</td></tr>
            {{end}}
            </tbody>
        </table>
        {{end}}

        <div class="footer">
            <p>Report generated by Argus on {{.GeneratedAt.Format "2006-01-02 15:04:05"}}</p>
        </div>
    </div>
</body>
</html>`

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "`", "\\`")
	s = strings.ReplaceAll(s, "*", "\\*")
	s = strings.ReplaceAll(s, "\r\n", "<br>")
	s = strings.ReplaceAll(s, "\n", "<br>")
	return s
}

func mdFenceBlock(s string) string {
	maxRun := 2
	curRun := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			curRun++
			if curRun > maxRun {
				maxRun = curRun
			}
		} else {
			curRun = 0
		}
	}
	fence := strings.Repeat("`", maxRun+1)
	if strings.HasSuffix(s, "\n") {
		return fence + "\n" + s + fence
	}
	return fence + "\n" + s + "\n" + fence
}

func init() {
	markdownTemplate = template.Must(template.New("markdown").Funcs(template.FuncMap{
		"ToUpper":      strings.ToUpper,
		"joinReasons":  joinReasons,
		"mdCell":       mdCell,
		"mdFenceBlock": mdFenceBlock,
	}).Parse(markdownTemplateStr))

	htmlTemplate = htmltemplate.Must(htmltemplate.New("html").Funcs(htmltemplate.FuncMap{
		"joinReasons": joinReasons,
	}).Parse(htmlTemplateStr))
}

// Generate creates a report for the given scan ID
func Generate(scanID int64) (*Report, error) {
	scan, err := database.GetScan(scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to get scan: %w", err)
	}

	stats, err := database.GetScanStats(scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to get scan stats: %w", err)
	}

	subdomains, err := database.GetSubdomains(scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to get subdomains: %w", err)
	}

	liveSubdomains, err := database.GetLiveSubdomains(scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to get live subdomains: %w", err)
	}

	ports, err := database.GetPorts(scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to get ports: %w", err)
	}

	urls, err := database.GetURLs(scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to get urls: %w", err)
	}

	topTargets, err := database.GetRankedURLs(scanID, 10)
	if err != nil {
		return nil, fmt.Errorf("failed to get roi targets: %w", err)
	}

	vulns, err := database.GetVulnerabilities(scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to get vulnerabilities: %w", err)
	}

	endpoints, err := database.GetEndpoints(scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to get endpoints: %w", err)
	}

	if subdomains == nil {
		subdomains = []database.Subdomain{}
	}
	if liveSubdomains == nil {
		liveSubdomains = []database.Subdomain{}
	}
	if ports == nil {
		ports = []database.Port{}
	}
	if urls == nil {
		urls = []database.URL{}
	}
	if topTargets == nil {
		topTargets = []database.URLROI{}
	}
	if vulns == nil {
		vulns = []database.Vulnerability{}
	}
	if endpoints == nil {
		endpoints = []database.Endpoint{}
	}

	jsSecrets, tlsIssues := buildReportSecurityData(scanID)

	return &Report{
		Scan:            scan,
		Stats:           stats,
		Subdomains:      subdomains,
		LiveSubdomains:  liveSubdomains,
		Ports:           ports,
		URLs:            urls,
		TopTargets:      topTargets,
		Vulnerabilities: vulns,
		Endpoints:       endpoints,
		JSSecrets:       jsSecrets,
		TLSIssues:       tlsIssues,
		GeneratedAt:     time.Now(),
	}, nil
}

func buildReportSecurityData(scanID int64) ([]JSSecretFinding, []TLSHygieneIssue) {
	var secrets []JSSecretFinding
	if matches, err := database.GetGFMatchesByScan(scanID); err == nil {
		var urls []string
		for u := range matches {
			urls = append(urls, u)
		}
		sort.Strings(urls)
		for _, u := range urls {
			for _, m := range matches[u] {
				if strings.EqualFold(m.Status, "invalid") {
					continue
				}
				secrets = append(secrets, JSSecretFinding{
					URL:      u,
					Pattern:  m.Pattern,
					Status:   m.Status,
					Evidence: m.Evidence,
				})
			}
		}
	}

	var tlsIssues []TLSHygieneIssue
	if metas, err := database.GetHostMetadata(scanID); err == nil {
		for _, hm := range metas {
			var tags []string
			if hm.SSLExpired {
				tags = append(tags, "expired_cert")
			}
			if hm.SSLSelfSigned {
				tags = append(tags, "self_signed_cert")
			}
			if hm.SSLMismatch {
				tags = append(tags, "hostname_mismatch")
			}
			if hm.WeakTLS {
				tags = append(tags, "weak_tls")
			}
			if hm.CORSWildcard {
				tags = append(tags, "cors_wildcard")
			}
			if hm.HasInsecureCookies {
				tags = append(tags, "insecure_cookies")
			}
			if hm.HasDangerousMethods {
				tags = append(tags, "dangerous_methods")
			}
			if len(tags) == 0 {
				continue
			}
			tlsIssues = append(tlsIssues, TLSHygieneIssue{
				Host:                hm.Host,
				BaseURL:             hm.BaseURL,
				SSLExpired:          hm.SSLExpired,
				SSLSelfSigned:       hm.SSLSelfSigned,
				SSLMismatch:         hm.SSLMismatch,
				WeakTLS:             hm.WeakTLS,
				CORSWildcard:        hm.CORSWildcard,
				HasInsecureCookies:  hm.HasInsecureCookies,
				HasDangerousMethods: hm.HasDangerousMethods,
				Summary:             strings.Join(tags, ", "),
			})
		}
		sort.Slice(tlsIssues, func(i, j int) bool {
			return tlsIssues[i].Host < tlsIssues[j].Host
		})
	}
	return secrets, tlsIssues
}

// Export exports the report to the specified format
func (r *Report) Export(format ReportFormat, outputPath string) error {
	if r == nil {
		return fmt.Errorf("report is nil")
	}
	// Ensure directory exists
	dir := filepath.Dir(outputPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}

	var content string
	var err error

	switch format {
	case FormatJSON:
		content, err = r.toJSON()
	case FormatMarkdown:
		content, err = r.toMarkdown()
	case FormatHTML:
		content, err = r.toHTML()
	case FormatText:
		content, err = r.toText()
	default:
		return fmt.Errorf("unsupported format: %s", format)
	}

	if err != nil {
		return err
	}

	return os.WriteFile(outputPath, []byte(content), 0644)
}

func normalizeReportForRender(r *Report) *Report {
	if r == nil {
		return &Report{
			Scan:  &database.Scan{},
			Stats: &database.ScanStats{Vulnerabilities: map[string]int{}},
		}
	}
	cp := *r
	if cp.Scan == nil {
		cp.Scan = &database.Scan{}
	}
	if cp.Stats == nil {
		cp.Stats = &database.ScanStats{Vulnerabilities: map[string]int{}}
	} else if cp.Stats.Vulnerabilities == nil {
		statsCopy := *cp.Stats
		statsCopy.Vulnerabilities = map[string]int{}
		cp.Stats = &statsCopy
	}
	return &cp
}

func (r *Report) toJSON() (string, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal to JSON: %w", err)
	}
	return string(data), nil
}

func (r *Report) toMarkdown() (string, error) {
	var buf strings.Builder
	if err := markdownTemplate.Execute(&buf, normalizeReportForRender(r)); err != nil {
		return "", fmt.Errorf("failed to execute template: %w", err)
	}
	return buf.String(), nil
}

func (r *Report) toHTML() (string, error) {
	var buf strings.Builder
	if err := htmlTemplate.Execute(&buf, normalizeReportForRender(r)); err != nil {
		return "", fmt.Errorf("failed to execute HTML template: %w", err)
	}
	return buf.String(), nil
}

func (r *Report) toText() (string, error) {
	nr := normalizeReportForRender(r)
	var sb strings.Builder

	sb.WriteString("=" + strings.Repeat("=", 60) + "\n")
	sb.WriteString("ARGUS SCAN REPORT\n")
	sb.WriteString("=" + strings.Repeat("=", 60) + "\n\n")

	sb.WriteString(fmt.Sprintf("Target: %s\n", nr.Scan.Target))
	sb.WriteString(fmt.Sprintf("Scan ID: %d\n", nr.Scan.ID))
	sb.WriteString(fmt.Sprintf("Status: %s\n", nr.Scan.Status))
	sb.WriteString(fmt.Sprintf("Started: %s\n\n", nr.Scan.StartedAt.Format("2006-01-02 15:04:05")))

	sb.WriteString("-" + strings.Repeat("-", 40) + "\n")
	sb.WriteString("SUMMARY\n")
	sb.WriteString("-" + strings.Repeat("-", 40) + "\n")
	sb.WriteString(fmt.Sprintf("Subdomains: %d (Live: %d)\n", nr.Stats.TotalSubdomains, nr.Stats.LiveSubdomains))
	sb.WriteString(fmt.Sprintf("Open Ports: %d\n", nr.Stats.TotalPorts))
	sb.WriteString(fmt.Sprintf("URLs: %d\n", nr.Stats.TotalURLs))
	sb.WriteString(fmt.Sprintf("Endpoints: %d\n", nr.Stats.TotalEndpoints))

	if len(nr.TopTargets) > 0 {
		sb.WriteString("\nTop ROI Targets:\n")
		for i, target := range nr.TopTargets {
			sb.WriteString(fmt.Sprintf("  %d. [%d] %s\n", i+1, target.Score, target.URL))
			if len(target.Reasons) > 0 {
				sb.WriteString(fmt.Sprintf("     %s\n", joinReasons(target.Reasons)))
			}
		}
	}

	writeTextVulnerabilities(&sb, nr)
	writeTextAssets(&sb, nr)

	sb.WriteString("\n\nGenerated: " + nr.GeneratedAt.Format("2006-01-02 15:04:05") + "\n")

	return sb.String(), nil
}

func writeTextVulnerabilities(sb *strings.Builder, nr *Report) {
	sb.WriteString("\nVulnerabilities:\n")
	severities := []string{"critical", "high", "medium", "low", "info", "unknown"}
	seenSev := make(map[string]bool, len(severities))
	for _, sev := range severities {
		seenSev[sev] = true
		if count, ok := nr.Stats.Vulnerabilities[sev]; ok {
			sb.WriteString(fmt.Sprintf("  %s: %d\n", strings.ToUpper(sev), count))
		}
	}
	var extraSevs []string
	for sev := range nr.Stats.Vulnerabilities {
		if !seenSev[sev] {
			extraSevs = append(extraSevs, sev)
		}
	}
	sort.Strings(extraSevs)
	for _, sev := range extraSevs {
		sb.WriteString(fmt.Sprintf("  %s: %d\n", strings.ToUpper(sev), nr.Stats.Vulnerabilities[sev]))
	}

	if len(nr.Vulnerabilities) > 0 {
		sb.WriteString("\n" + "-" + strings.Repeat("-", 40) + "\n")
		sb.WriteString("VULNERABILITIES\n")
		sb.WriteString("-" + strings.Repeat("-", 40) + "\n")
		for _, v := range nr.Vulnerabilities {
			sb.WriteString(fmt.Sprintf("\n[%s] %s\n", strings.ToUpper(v.Severity), v.Name))
			sb.WriteString(fmt.Sprintf("  Host: %s\n", v.Host))
			if v.URL != "" {
				sb.WriteString(fmt.Sprintf("  URL: %s\n", v.URL))
			}
			if v.TemplateID != "" {
				sb.WriteString(fmt.Sprintf("  Template: %s\n", v.TemplateID))
			}
		}
	}
}

func writeTextAssets(sb *strings.Builder, nr *Report) {
	sb.WriteString("\n" + "-" + strings.Repeat("-", 40) + "\n")
	sb.WriteString("LIVE SUBDOMAINS\n")
	sb.WriteString("-" + strings.Repeat("-", 40) + "\n")
	for _, s := range nr.LiveSubdomains {
		if s.IPAddress != "" {
			sb.WriteString(fmt.Sprintf("%s (%s)\n", s.Domain, s.IPAddress))
		} else {
			sb.WriteString(s.Domain + "\n")
		}
	}

	if len(nr.URLs) > 0 {
		sb.WriteString("\n" + "-" + strings.Repeat("-", 40) + "\n")
		sb.WriteString("URLS\n")
		sb.WriteString("-" + strings.Repeat("-", 40) + "\n")
		for _, u := range nr.URLs {
			if u.Title != "" {
				sb.WriteString(fmt.Sprintf("  [%d] %s (%s)\n", u.StatusCode, u.URL, u.Title))
			} else {
				sb.WriteString(fmt.Sprintf("  [%d] %s\n", u.StatusCode, u.URL))
			}
		}
	}

	if len(nr.Endpoints) > 0 {
		sb.WriteString("\n" + "-" + strings.Repeat("-", 40) + "\n")
		sb.WriteString("ENDPOINTS\n")
		sb.WriteString("-" + strings.Repeat("-", 40) + "\n")
		for _, e := range nr.Endpoints {
			method := e.Method
			if method == "" {
				method = "GET"
			}
			sb.WriteString(fmt.Sprintf("  [%s] %s\n", method, e.URL))
		}
	}

	if len(nr.JSSecrets) > 0 {
		sb.WriteString("\n" + "-" + strings.Repeat("-", 40) + "\n")
		sb.WriteString("JS SECRETS\n")
		sb.WriteString("-" + strings.Repeat("-", 40) + "\n")
		for _, s := range nr.JSSecrets {
			sb.WriteString(fmt.Sprintf("  [%s] %s (%s)\n", s.Status, s.Pattern, s.URL))
		}
	}

	if len(nr.TLSIssues) > 0 {
		sb.WriteString("\n" + "-" + strings.Repeat("-", 40) + "\n")
		sb.WriteString("TLS & HEADER HYGIENE\n")
		sb.WriteString("-" + strings.Repeat("-", 40) + "\n")
		for _, t := range nr.TLSIssues {
			sb.WriteString(fmt.Sprintf("  %s: %s\n", t.Host, t.Summary))
		}
	}
}

// QuickSummary returns a brief text summary
func (r *Report) QuickSummary() string {
	nr := normalizeReportForRender(r)
	return quickSummaryFromStats(nr.Scan, nr.Stats)
}

func quickSummaryFromStats(scan *database.Scan, stats *database.ScanStats) string {
	if scan == nil {
		scan = &database.Scan{}
	}
	if stats == nil {
		stats = &database.ScanStats{}
	}
	var criticalCount, highCount int
	for sev, count := range stats.Vulnerabilities {
		switch strings.ToLower(strings.TrimSpace(sev)) {
		case "critical":
			criticalCount += count
		case "high":
			highCount += count
		}
	}

	return fmt.Sprintf(
		"Target: %s | Subdomains: %d (Live: %d) | Ports: %d | Vulns: %d critical, %d high",
		scan.Target,
		stats.TotalSubdomains,
		stats.LiveSubdomains,
		stats.TotalPorts,
		criticalCount,
		highCount,
	)
}

// ExportScan streams scan results directly to outputPath in the requested format
// (using O(1) memory for URL/Endpoint/Subdomain/Port tables) and returns the
// short quick-summary line.
func ExportScan(ctx context.Context, scanID int64, format ReportFormat, outputPath string) (string, error) {
	scanRec, err := database.GetScan(scanID)
	if err != nil {
		return "", fmt.Errorf("failed to get scan: %w", err)
	}
	stats, err := database.GetScanStats(scanID)
	if err != nil {
		return "", fmt.Errorf("failed to get scan stats: %w", err)
	}
	topTargets, err := database.GetRankedURLs(scanID, 10)
	if err != nil {
		return "", fmt.Errorf("failed to get roi targets: %w", err)
	}
	if topTargets == nil {
		topTargets = []database.URLROI{}
	}

	dir := filepath.Dir(outputPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", fmt.Errorf("failed to create directory: %w", err)
	}

	f, err := os.Create(outputPath)
	if err != nil {
		return "", err
	}
	w := bufio.NewWriter(f)
	aborted := true
	defer func() {
		if aborted {
			_ = f.Close()
			_ = os.Remove(outputPath)
		}
	}()

	now := time.Now()
	switch format {
	case FormatMarkdown:
		err = writeMarkdownStream(ctx, w, scanRec, stats, topTargets, now)
	case FormatJSON:
		err = writeJSONStream(ctx, w, scanRec, stats, topTargets, now)
	case FormatHTML, FormatText:
		err = writeSummaryDoc(ctx, w, format, scanRec, stats, topTargets, now)
	default:
		err = fmt.Errorf("unsupported format: %s", format)
	}
	if err != nil {
		return "", err
	}
	if err := w.Flush(); err != nil {
		return "", err
	}
	_ = f.Sync()
	if err := f.Close(); err != nil {
		return "", err
	}
	aborted = false
	return quickSummaryFromStats(scanRec, stats), nil
}

func writeSummaryDoc(ctx context.Context, w io.Writer, format ReportFormat, scanRec *database.Scan, stats *database.ScanStats, topTargets []database.URLROI, now time.Time) error {
	var liveSubs []database.Subdomain
	if err := database.StreamSubdomains(ctx, scanRec.ID, database.PageQueryOptions{LiveOnly: true}, func(s database.Subdomain) error {
		liveSubs = append(liveSubs, s)
		return nil
	}); err != nil {
		return fmt.Errorf("failed to get live subdomains: %w", err)
	}
	var ports []database.Port
	if err := database.StreamPorts(ctx, scanRec.ID, database.PageQueryOptions{}, func(p database.Port) error {
		ports = append(ports, p)
		return nil
	}); err != nil {
		return fmt.Errorf("failed to get ports: %w", err)
	}
	var vulns []database.Vulnerability
	if err := database.StreamVulnerabilities(ctx, scanRec.ID, database.PageQueryOptions{}, func(v database.Vulnerability) error {
		vulns = append(vulns, v)
		return nil
	}); err != nil {
		return fmt.Errorf("failed to get vulnerabilities: %w", err)
	}

	jsSecrets, tlsIssues := buildReportSecurityData(scanRec.ID)

	rpt := &Report{
		Scan:            scanRec,
		Stats:           stats,
		LiveSubdomains:  liveSubs,
		Ports:           ports,
		TopTargets:      topTargets,
		Vulnerabilities: vulns,
		JSSecrets:       jsSecrets,
		TLSIssues:       tlsIssues,
		GeneratedAt:     now,
	}
	if format == FormatHTML {
		return htmlTemplate.Execute(w, rpt)
	}
	txt, err := rpt.toText()
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, txt)
	return err
}

func writeMarkdownStream(ctx context.Context, w io.Writer, scanRec *database.Scan, stats *database.ScanStats, topTargets []database.URLROI, now time.Time) error {
	if err := writeMarkdownHeaderSummary(w, scanRec, stats); err != nil {
		return err
	}
	if err := writeMarkdownVulnsSection(ctx, w, scanRec.ID); err != nil {
		return err
	}
	if err := writeMarkdownSubdomainsSection(ctx, w, scanRec.ID, stats.LiveSubdomains); err != nil {
		return err
	}
	if err := writeMarkdownPortsSection(ctx, w, scanRec.ID, stats.TotalPorts); err != nil {
		return err
	}
	if err := writeMarkdownURLsSection(ctx, w, scanRec.ID, stats.TotalURLs); err != nil {
		return err
	}
	if err := writeMarkdownROISection(w, topTargets); err != nil {
		return err
	}
	if err := writeMarkdownEndpointsSection(ctx, w, scanRec.ID, stats.TotalEndpoints); err != nil {
		return err
	}
	if err := writeMarkdownSecuritySections(w, scanRec.ID); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "\n---\n\n*Report generated by Argus on %s*\n", now.Format("2006-01-02 15:04:05"))
	return err
}

func writeMarkdownSecuritySections(w io.Writer, scanID int64) error {
	secrets, tlsIssues := buildReportSecurityData(scanID)
	if len(secrets) > 0 {
		if _, err := fmt.Fprintf(w, "\n---\n\n## JS Secrets & Sensitive Matches (%d)\n\n| URL | Pattern | Status | Evidence |\n|-----|---------|--------|----------|\n", len(secrets)); err != nil {
			return err
		}
		for _, s := range secrets {
			if _, err := fmt.Fprintf(w, "| %s | %s | %s | %s |\n", mdCell(s.URL), mdCell(s.Pattern), mdCell(s.Status), mdCell(s.Evidence)); err != nil {
				return err
			}
		}
	}
	if len(tlsIssues) > 0 {
		if _, err := fmt.Fprintf(w, "\n---\n\n## TLS & Header Hygiene (%d)\n\n| Host | Issues | Base URL |\n|------|--------|----------|\n", len(tlsIssues)); err != nil {
			return err
		}
		for _, t := range tlsIssues {
			if _, err := fmt.Fprintf(w, "| %s | %s | %s |\n", mdCell(t.Host), mdCell(t.Summary), mdCell(t.BaseURL)); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeMarkdownHeaderSummary(w io.Writer, scanRec *database.Scan, stats *database.ScanStats) error {
	if _, err := fmt.Fprintf(w, "# Argus Scan Report\n\n## Scan Information\n\n| Field | Value |\n|-------|-------|\n| **Target** | %s |\n| **Scan ID** | %d |\n| **Type** | %s |\n| **Status** | %s |\n| **Started** | %s |\n",
		mdCell(scanRec.Target), scanRec.ID, mdCell(scanRec.Type), mdCell(scanRec.Status), scanRec.StartedAt.Format("2006-01-02 15:04:05")); err != nil {
		return err
	}
	if scanRec.CompletedAt != nil {
		if _, err := fmt.Fprintf(w, "| **Completed** | %s |\n", scanRec.CompletedAt.Format("2006-01-02 15:04:05")); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "| **Results Directory** | %s |\n\n---\n\n## Summary\n\n| Metric | Count |\n|--------|-------|\n| **Total Subdomains** | %d |\n| **Live Subdomains** | %d |\n| **Open Ports** | %d |\n| **URLs Discovered** | %d |\n| **Endpoints Found** | %d |\n\n### Vulnerabilities by Severity\n\n| Severity | Count |\n|----------|-------|\n",
		mdCell(scanRec.ResultDir), stats.TotalSubdomains, stats.LiveSubdomains, stats.TotalPorts, stats.TotalURLs, stats.TotalEndpoints); err != nil {
		return err
	}
	for sev, count := range stats.Vulnerabilities {
		if _, err := fmt.Fprintf(w, "| **%s** | %d |\n", mdCell(strings.ToUpper(sev)), count); err != nil {
			return err
		}
	}
	return nil
}

func writeMarkdownVulnsSection(ctx context.Context, w io.Writer, scanID int64) error {
	if _, err := io.WriteString(w, "\n---\n\n## Vulnerabilities\n\n"); err != nil {
		return err
	}
	vulnCount := 0
	if err := database.StreamVulnerabilities(ctx, scanID, database.PageQueryOptions{}, func(v database.Vulnerability) error {
		vulnCount++
		return writeMarkdownVulnCard(w, v)
	}); err != nil {
		return err
	}
	if vulnCount == 0 {
		_, err := io.WriteString(w, "No vulnerabilities found.\n")
		return err
	}
	return nil
}

func writeMarkdownVulnCard(w io.Writer, v database.Vulnerability) error {
	if _, err := fmt.Fprintf(w, "### %s: %s\n\n- **Host:** %s\n", strings.ToUpper(v.Severity), v.Name, v.Host); err != nil {
		return err
	}
	if v.URL != "" {
		if _, err := fmt.Fprintf(w, "- **URL:** %s\n", v.URL); err != nil {
			return err
		}
	}
	if v.TemplateID != "" {
		if _, err := fmt.Fprintf(w, "- **Template:** %s\n", v.TemplateID); err != nil {
			return err
		}
	}
	if v.Description != "" {
		if _, err := fmt.Fprintf(w, "- **Description:** %s\n", v.Description); err != nil {
			return err
		}
	}
	if v.Evidence != "" {
		if _, err := fmt.Fprintf(w, "\n**Evidence:**\n%s\n", mdFenceBlock(v.Evidence)); err != nil {
			return err
		}
	}
	_, err := io.WriteString(w, "\n---\n")
	return err
}

func writeMarkdownSubdomainsSection(ctx context.Context, w io.Writer, scanID int64, total int) error {
	if _, err := fmt.Fprintf(w, "\n## Live Subdomains (%d)\n\n", total); err != nil {
		return err
	}
	if total == 0 {
		_, err := io.WriteString(w, "No live subdomains found.\n")
		return err
	}
	if _, err := io.WriteString(w, "| Domain | IP Address | Source |\n|--------|------------|--------|\n"); err != nil {
		return err
	}
	return database.StreamSubdomains(ctx, scanID, database.PageQueryOptions{LiveOnly: true}, func(s database.Subdomain) error {
		_, err := fmt.Fprintf(w, "| %s | %s | %s |\n", mdCell(s.Domain), mdCell(s.IPAddress), mdCell(s.Source))
		return err
	})
}

func writeMarkdownPortsSection(ctx context.Context, w io.Writer, scanID int64, total int) error {
	if _, err := fmt.Fprintf(w, "\n---\n\n## Open Ports (%d)\n\n", total); err != nil {
		return err
	}
	if total == 0 {
		_, err := io.WriteString(w, "No open ports found.\n")
		return err
	}
	if _, err := io.WriteString(w, "| Host | Port | Protocol | Service |\n|------|------|----------|---------|\n"); err != nil {
		return err
	}
	return database.StreamPorts(ctx, scanID, database.PageQueryOptions{}, func(p database.Port) error {
		_, err := fmt.Fprintf(w, "| %s | %d | %s | %s |\n", mdCell(p.Host), p.Port, mdCell(p.Protocol), mdCell(p.Service))
		return err
	})
}

func writeMarkdownURLsSection(ctx context.Context, w io.Writer, scanID int64, total int) error {
	if _, err := fmt.Fprintf(w, "\n---\n\n## URLs (%d)\n\n", total); err != nil {
		return err
	}
	if total == 0 {
		_, err := io.WriteString(w, "No URLs discovered.\n")
		return err
	}
	if _, err := io.WriteString(w, "| URL | Status | Title |\n|-----|--------|-------|\n"); err != nil {
		return err
	}
	return database.StreamURLs(ctx, scanID, database.PageQueryOptions{}, func(u database.URL) error {
		_, err := fmt.Fprintf(w, "| %s | %d | %s |\n", mdCell(u.URL), u.StatusCode, mdCell(u.Title))
		return err
	})
}

func writeMarkdownROISection(w io.Writer, topTargets []database.URLROI) error {
	if _, err := fmt.Fprintf(w, "\n---\n\n## Top ROI Targets (%d)\n\n", len(topTargets)); err != nil {
		return err
	}
	if len(topTargets) == 0 {
		_, err := io.WriteString(w, "No ROI targets available.\n")
		return err
	}
	if _, err := io.WriteString(w, "| Score | URL | Why |\n|-------|-----|-----|\n"); err != nil {
		return err
	}
	for _, t := range topTargets {
		if _, err := fmt.Fprintf(w, "| %d | %s | %s |\n", t.Score, mdCell(t.URL), mdCell(joinReasons(t.Reasons))); err != nil {
			return err
		}
	}
	return nil
}

func writeMarkdownEndpointsSection(ctx context.Context, w io.Writer, scanID int64, total int) error {
	if _, err := fmt.Fprintf(w, "\n---\n\n## Endpoints (%d)\n\n", total); err != nil {
		return err
	}
	if total == 0 {
		_, err := io.WriteString(w, "No endpoints found.\n")
		return err
	}
	if _, err := io.WriteString(w, "| Endpoint | Method | Source |\n|----------|--------|--------|\n"); err != nil {
		return err
	}
	return database.StreamEndpoints(ctx, scanID, database.PageQueryOptions{}, func(e database.Endpoint) error {
		_, err := fmt.Fprintf(w, "| %s | %s | %s |\n", mdCell(e.URL), mdCell(e.Method), mdCell(e.Source))
		return err
	})
}

func writeJSONStream(ctx context.Context, w io.Writer, scanRec *database.Scan, stats *database.ScanStats, topTargets []database.URLROI, now time.Time) error {
	if _, err := io.WriteString(w, "{\n"); err != nil {
		return err
	}
	if err := writeJSONField(w, "scan", scanRec, true); err != nil {
		return err
	}
	if err := writeJSONField(w, "stats", stats, true); err != nil {
		return err
	}
	if err := writeJSONStreamField(w, "subdomains", true, func(emit func(any) error) error {
		return database.StreamSubdomains(ctx, scanRec.ID, database.PageQueryOptions{}, func(s database.Subdomain) error { return emit(s) })
	}); err != nil {
		return err
	}
	if err := writeJSONStreamField(w, "live_subdomains", true, func(emit func(any) error) error {
		return database.StreamSubdomains(ctx, scanRec.ID, database.PageQueryOptions{LiveOnly: true}, func(s database.Subdomain) error { return emit(s) })
	}); err != nil {
		return err
	}
	if err := writeJSONStreamField(w, "ports", true, func(emit func(any) error) error {
		return database.StreamPorts(ctx, scanRec.ID, database.PageQueryOptions{}, func(p database.Port) error { return emit(p) })
	}); err != nil {
		return err
	}
	if err := writeJSONStreamField(w, "urls", true, func(emit func(any) error) error {
		return database.StreamURLs(ctx, scanRec.ID, database.PageQueryOptions{}, func(u database.URL) error { return emit(u) })
	}); err != nil {
		return err
	}
	if err := writeJSONField(w, "top_targets", topTargets, true); err != nil {
		return err
	}
	if err := writeJSONStreamField(w, "vulnerabilities", true, func(emit func(any) error) error {
		return database.StreamVulnerabilities(ctx, scanRec.ID, database.PageQueryOptions{}, func(v database.Vulnerability) error { return emit(v) })
	}); err != nil {
		return err
	}
	if err := writeJSONStreamField(w, "endpoints", true, func(emit func(any) error) error {
		return database.StreamEndpoints(ctx, scanRec.ID, database.PageQueryOptions{}, func(e database.Endpoint) error { return emit(e) })
	}); err != nil {
		return err
	}
	jsSecrets, tlsIssues := buildReportSecurityData(scanRec.ID)
	if len(jsSecrets) > 0 {
		if err := writeJSONField(w, "js_secrets", jsSecrets, true); err != nil {
			return err
		}
	}
	if len(tlsIssues) > 0 {
		if err := writeJSONField(w, "tls_issues", tlsIssues, true); err != nil {
			return err
		}
	}
	if err := writeJSONField(w, "generated_at", now, false); err != nil {
		return err
	}
	_, err := io.WriteString(w, "}\n")
	return err
}

func writeJSONField(w io.Writer, key string, val any, comma bool) error {
	b, err := json.MarshalIndent(val, "  ", "  ")
	if err != nil {
		return err
	}
	suffix := "\n"
	if comma {
		suffix = ",\n"
	}
	_, err = fmt.Fprintf(w, "  %q: %s%s", key, string(b), suffix)
	return err
}

func writeJSONStreamField(w io.Writer, key string, comma bool, streamFn func(func(any) error) error) error {
	if _, err := fmt.Fprintf(w, "  %q: [", key); err != nil {
		return err
	}
	first := true
	err := streamFn(func(item any) error {
		b, mErr := json.MarshalIndent(item, "    ", "  ")
		if mErr != nil {
			return mErr
		}
		if first {
			if _, wErr := io.WriteString(w, "\n    "); wErr != nil {
				return wErr
			}
			first = false
		} else {
			if _, wErr := io.WriteString(w, ",\n    "); wErr != nil {
				return wErr
			}
		}
		_, wErr := w.Write(b)
		return wErr
	})
	if err != nil {
		return err
	}
	suffix := "]\n"
	if comma {
		suffix = "],\n"
	}
	if !first {
		if _, err := io.WriteString(w, "\n  "); err != nil {
			return err
		}
	}
	_, err = io.WriteString(w, suffix)
	return err
}

func joinReasons(reasons []string) string {
	if len(reasons) == 0 {
		return "-"
	}
	if len(reasons) > 5 {
		remaining := len(reasons) - 5
		return strings.Join(reasons[:5], "; ") + fmt.Sprintf("; ... +%d more", remaining)
	}
	return strings.Join(reasons, "; ")
}
