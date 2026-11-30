package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// PageCursor holds boundary keyset values for O(log N) keyset pagination.
// Direction >= 0 steps forward after the boundary; Direction < 0 steps backward before it.
type PageCursor struct {
	Direction int
	Str1      string
	Str2      string
	Int1      int64
	Int2      int64
}

// PageCursorPair stores boundary cursors of a fetched page for keyset navigation.
type PageCursorPair struct {
	First *PageCursor
	Last  *PageCursor
}

// PageQueryOptions configures paginated and streaming queries across all result tabs.
type PageQueryOptions struct {
	LiveOnly      bool
	Severity      string
	Filter        string
	SortMode      string
	Limit         int
	Offset        int
	KnownTotal    int // >= 0 skips SELECT COUNT(*)
	Cursor        *PageCursor
	ResultCursors *PageCursorPair
}

func normalizePageParams(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

func likePattern(filter string) string {
	f := strings.ToLower(strings.TrimSpace(filter))
	f = strings.ReplaceAll(f, `\`, `\\`)
	f = strings.ReplaceAll(f, `%`, `\%`)
	f = strings.ReplaceAll(f, `_`, `\_`)
	return "%" + f + "%"
}

// VulnSeverityRank maps a vulnerability severity string to its sort rank (critical=1 .. info=5, other=6).
func VulnSeverityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 1
	case "high":
		return 2
	case "medium":
		return 3
	case "low":
		return 4
	case "info":
		return 5
	default:
		return 6
	}
}

// FormatPortTarget returns the host:port representation matching TUI click-to-copy formatting.
func FormatPortTarget(p Port) string {
	host := strings.TrimSpace(p.Host)
	if host == "" {
		return ""
	}
	if p.Port <= 0 || strings.Contains(host, "://") {
		return host
	}
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(p.Port))
}

func reverseSlice[T any](items []T) {
	for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
		items[i], items[j] = items[j], items[i]
	}
}

func appendStreamLimitOffset(query string, args []any, limit, offset int) (string, []any) {
	if offset < 0 {
		offset = 0
	}
	if limit > 0 {
		if offset > 0 {
			return query + ` LIMIT ? OFFSET ?`, append(args, limit, offset)
		}
		return query + ` LIMIT ?`, append(args, limit)
	}
	if offset > 0 {
		return query + ` LIMIT -1 OFFSET ?`, append(args, offset)
	}
	return query, args
}

func resolvePageTotal(ctx context.Context, knownTotal int, query string, args ...any) (int, error) {
	if knownTotal >= 0 {
		return knownTotal, nil
	}
	var total int
	if err := DB.QueryRowContext(ctx, query, args...).Scan(&total); err != nil {
		return 0, err
	}
	return total, nil
}

type pageQuerySpec[T any] struct {
	selectCols    string
	fromClause    string
	whereClause   string
	baseArgs      []any
	orderByFn     func(sortMode string, reverse bool) string
	cursorPredFn  func(c *PageCursor, backward bool) (string, []any)
	scanFn        func(*sql.Rows) (T, error)
	extractCursor func(T) *PageCursor
}

func scanPagedRows[T any](rows *sql.Rows, limit int, scanFn func(*sql.Rows) (T, error)) ([]T, error) {
	items := make([]T, 0, limit)
	for rows.Next() {
		item, err := scanFn(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func executePagedQuery[T any](ctx context.Context, spec pageQuerySpec[T], opts PageQueryOptions) ([]T, int, error) {
	if opts.ResultCursors != nil {
		opts.ResultCursors.First = nil
		opts.ResultCursors.Last = nil
	}
	limit, offset := normalizePageParams(opts.Limit, opts.Offset)

	total, err := resolvePageTotal(ctx, opts.KnownTotal, `SELECT COUNT(*) FROM `+spec.fromClause+` WHERE `+spec.whereClause, spec.baseArgs...)
	if err != nil {
		return nil, 0, err
	}

	sortMode := strings.ToLower(strings.TrimSpace(opts.SortMode))
	useCursor := opts.Cursor != nil && (sortMode == "" || sortMode == "default") && spec.cursorPredFn != nil
	if total == 0 || (!useCursor && offset >= total) {
		return nil, total, nil
	}

	queryWhere, pageArgs, limitClause, backward := buildPagedWindow(spec, opts, useCursor, limit, offset)
	rows, err := DB.QueryContext(
		ctx,
		`SELECT `+spec.selectCols+` FROM `+spec.fromClause+` WHERE `+queryWhere+` ORDER BY `+spec.orderByFn(opts.SortMode, backward)+limitClause,
		pageArgs...,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items, err := scanPagedRows(rows, limit, spec.scanFn)
	if err != nil {
		return nil, 0, err
	}
	if backward {
		reverseSlice(items)
	}
	if opts.ResultCursors != nil && len(items) > 0 && spec.extractCursor != nil {
		opts.ResultCursors.First = spec.extractCursor(items[0])
		opts.ResultCursors.Last = spec.extractCursor(items[len(items)-1])
	}
	return items, total, nil
}

func buildPagedWindow[T any](spec pageQuerySpec[T], opts PageQueryOptions, useCursor bool, limit, offset int) (string, []any, string, bool) {
	args := append([]any{}, spec.baseArgs...)
	if useCursor {
		backward := opts.Cursor.Direction < 0
		pred, cArgs := spec.cursorPredFn(opts.Cursor, backward)
		args = append(args, cArgs...)
		args = append(args, limit)
		return spec.whereClause + ` AND ` + pred, args, ` LIMIT ?`, backward
	}
	args = append(args, limit, offset)
	return spec.whereClause, args, ` LIMIT ? OFFSET ?`, false
}

func executeStreamQuery[T any](ctx context.Context, spec pageQuerySpec[T], opts PageQueryOptions, fn func(T) error) error {
	query := `SELECT ` + spec.selectCols + ` FROM ` + spec.fromClause + ` WHERE ` + spec.whereClause + ` ORDER BY ` + spec.orderByFn(opts.SortMode, false)
	query, args := appendStreamLimitOffset(query, spec.baseArgs, opts.Limit, opts.Offset)

	rows, err := DB.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		item, err := spec.scanFn(rows)
		if err != nil {
			return err
		}
		if err := fn(item); err != nil {
			return err
		}
	}
	return rows.Err()
}

// RefreshLiveHosts rebuilds the per-connection temp live-host index for scanID.
func RefreshLiveHosts(scanID int64) error {
	return RefreshLiveHostsContext(context.Background(), scanID)
}

// RefreshLiveHostsContext rebuilds the per-connection temp live-host index for scanID using ctx.
func RefreshLiveHostsContext(ctx context.Context, scanID int64) error {
	if DB == nil {
		return ErrDBNotInitialized
	}
	return ensureTempLiveHostsCtx(ctx, scanID, true)
}

func ensureTempLiveHostsCtx(ctx context.Context, scanID int64, force bool) error {
	_, err := DB.ExecContext(ctx, `
		CREATE TEMP TABLE IF NOT EXISTS _live_hosts_meta (
			scan_id INTEGER PRIMARY KEY,
			version INTEGER NOT NULL
		);
		CREATE TEMP TABLE IF NOT EXISTS _live_hosts (
			scan_id INTEGER NOT NULL,
			host TEXT NOT NULL,
			PRIMARY KEY (scan_id, host)
		);
	`)
	if err != nil {
		return err
	}

	curVer := dataVersion.Load()
	if !force {
		var cachedVer uint64
		err := DB.QueryRowContext(ctx, `SELECT version FROM temp._live_hosts_meta WHERE scan_id = ?`, scanID).Scan(&cachedVer)
		if err == nil && cachedVer == curVer {
			return nil
		}
	}

	// Only comma-separated IP strings need Go splitting; domains and HTTP-live hosts copy directly inside SQLite.
	liveIPs, err := collectLiveSubdomainIPsCtx(ctx, scanID)
	if err != nil {
		return err
	}

	tx, err := DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM temp._live_hosts`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM temp._live_hosts_meta`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(
		ctx,
		`INSERT OR IGNORE INTO temp._live_hosts (scan_id, host)
		 SELECT scan_id, LOWER(TRIM(domain)) FROM subdomains WHERE scan_id = ? AND is_live = TRUE AND TRIM(domain) != ''`,
		scanID,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(
		ctx,
		`INSERT OR IGNORE INTO temp._live_hosts (scan_id, host)
		 SELECT scan_id, LOWER(TRIM(host)) FROM urls WHERE scan_id = ? AND status_code > 0 AND host IS NOT NULL AND TRIM(host) != ''`,
		scanID,
	); err != nil {
		return err
	}

	if err := insertLiveIPsTx(ctx, tx, scanID, liveIPs); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `INSERT INTO temp._live_hosts_meta (scan_id, version) VALUES (?, ?)`, scanID, curVer); err != nil {
		return err
	}
	return tx.Commit()
}

func insertLiveIPsTx(ctx context.Context, tx *sql.Tx, scanID int64, liveIPs []string) error {
	if len(liveIPs) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO temp._live_hosts (scan_id, host) VALUES (?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, ip := range liveIPs {
		if _, err := stmt.ExecContext(ctx, scanID, ip); err != nil {
			return err
		}
	}
	return nil
}

func collectLiveSubdomainIPsCtx(ctx context.Context, scanID int64) ([]string, error) {
	rows, err := DB.QueryContext(
		ctx,
		`SELECT ip_address FROM subdomains WHERE scan_id = ? AND is_live = TRUE AND ip_address IS NOT NULL AND TRIM(ip_address) != ''`,
		scanID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ips []string
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		for _, part := range strings.Split(raw, ",") {
			if p := strings.ToLower(strings.TrimSpace(part)); p != "" {
				ips = append(ips, p)
			}
		}
	}
	return ips, rows.Err()
}

// --- Tab 0: Subdomains ---

func buildSubdomainsSpec(scanID int64, opts PageQueryOptions) pageQuerySpec[Subdomain] {
	where := []string{"scan_id = ?"}
	args := []any{scanID}
	if opts.LiveOnly {
		where = append(where, "is_live = 1")
	}
	if strings.TrimSpace(opts.Filter) != "" {
		pat := likePattern(opts.Filter)
		where = append(where, `(LOWER(domain) LIKE ? ESCAPE '\' OR LOWER(IFNULL(ip_address, '')) LIKE ? ESCAPE '\' OR LOWER(IFNULL(source, '')) LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat, pat)
	}
	return pageQuerySpec[Subdomain]{
		selectCols:  `id, scan_id, domain, source, is_live, ip_address, created_at`,
		fromClause:  `subdomains`,
		whereClause: strings.Join(where, " AND "),
		baseArgs:    args,
		orderByFn:   subdomainsOrderBy,
		cursorPredFn: func(c *PageCursor, backward bool) (string, []any) {
			if backward {
				return `domain < ?`, []any{c.Str1}
			}
			return `domain > ?`, []any{c.Str1}
		},
		scanFn: scanSubdomainRow,
		extractCursor: func(s Subdomain) *PageCursor {
			return &PageCursor{Str1: s.Domain, Int1: s.ID}
		},
	}
}

func subdomainsOrderBy(sortMode string, reverse bool) string {
	switch strings.ToLower(strings.TrimSpace(sortMode)) {
	case "live":
		return "is_live DESC, domain ASC"
	case "source":
		return "LOWER(IFNULL(source, '')) ASC, domain ASC"
	default:
		if reverse {
			return "domain DESC"
		}
		return "domain ASC"
	}
}

func scanSubdomainRow(rows *sql.Rows) (Subdomain, error) {
	var s Subdomain
	var sourceNull, ip sql.NullString
	if err := rows.Scan(&s.ID, &s.ScanID, &s.Domain, &sourceNull, &s.IsLive, &ip, &s.CreatedAt); err != nil {
		return s, err
	}
	if sourceNull.Valid {
		s.Source = sourceNull.String
	}
	if ip.Valid {
		s.IPAddress = ip.String
	}
	return s, nil
}

// QuerySubdomainsPage returns one paginated slice of subdomains and total matching row count.
func QuerySubdomainsPage(scanID int64, liveOnly bool, filter string, limit, offset int) ([]Subdomain, int, error) {
	return QuerySubdomainsPageWithOpts(context.Background(), scanID, PageQueryOptions{
		LiveOnly:   liveOnly,
		Filter:     filter,
		Limit:      limit,
		Offset:     offset,
		KnownTotal: -1,
	})
}

// QuerySubdomainsPageWithOpts returns a paginated slice of subdomains using sort, count cache, and keyset options.
func QuerySubdomainsPageWithOpts(ctx context.Context, scanID int64, opts PageQueryOptions) ([]Subdomain, int, error) {
	if DB == nil {
		return nil, 0, ErrDBNotInitialized
	}
	return executePagedQuery(ctx, buildSubdomainsSpec(scanID, opts), opts)
}

// StreamSubdomains streams matching subdomains row-by-row without buffering full slices in memory.
func StreamSubdomains(ctx context.Context, scanID int64, opts PageQueryOptions, fn func(Subdomain) error) error {
	if DB == nil {
		return ErrDBNotInitialized
	}
	return executeStreamQuery(ctx, buildSubdomainsSpec(scanID, opts), opts, fn)
}

// --- Tab 1: Ports ---

func buildPortsSpec(scanID int64, opts PageQueryOptions) pageQuerySpec[Port] {
	where := []string{"scan_id = ?"}
	args := []any{scanID}
	if opts.LiveOnly {
		where = append(where, `EXISTS (SELECT 1 FROM temp._live_hosts lh WHERE lh.scan_id = ports.scan_id AND lh.host = ports.norm_host)`)
	}
	if strings.TrimSpace(opts.Filter) != "" {
		pat := likePattern(opts.Filter)
		where = append(where, `(LOWER(host) LIKE ? ESCAPE '\' OR CAST(port AS TEXT) LIKE ? ESCAPE '\' OR LOWER(IFNULL(protocol, '')) LIKE ? ESCAPE '\' OR LOWER(IFNULL(service, '')) LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat, pat, pat)
	}
	return pageQuerySpec[Port]{
		selectCols:  `id, scan_id, host, port, protocol, service, created_at`,
		fromClause:  `ports`,
		whereClause: strings.Join(where, " AND "),
		baseArgs:    args,
		orderByFn:   portsOrderBy,
		cursorPredFn: func(c *PageCursor, backward bool) (string, []any) {
			if backward {
				return `(host < ? OR (host = ? AND (port < ? OR (port = ? AND id < ?))))`, []any{c.Str1, c.Str1, c.Int1, c.Int1, c.Int2}
			}
			return `(host > ? OR (host = ? AND (port > ? OR (port = ? AND id > ?))))`, []any{c.Str1, c.Str1, c.Int1, c.Int1, c.Int2}
		},
		scanFn: scanPortRow,
		extractCursor: func(p Port) *PageCursor {
			return &PageCursor{Str1: p.Host, Int1: int64(p.Port), Int2: p.ID}
		},
	}
}

func portsOrderBy(sortMode string, reverse bool) string {
	switch strings.ToLower(strings.TrimSpace(sortMode)) {
	case "port":
		return "port ASC, host ASC, id ASC"
	case "service":
		return "LOWER(IFNULL(service, '')) ASC, host ASC, port ASC, id ASC"
	default:
		if reverse {
			return "host DESC, port DESC, id DESC"
		}
		return "host ASC, port ASC, id ASC"
	}
}

func scanPortRow(rows *sql.Rows) (Port, error) {
	var p Port
	var service sql.NullString
	if err := rows.Scan(&p.ID, &p.ScanID, &p.Host, &p.Port, &p.Protocol, &service, &p.CreatedAt); err != nil {
		return p, err
	}
	if service.Valid {
		p.Service = service.String
	}
	return p, nil
}

// QueryPortsPage returns one paginated slice of open ports and total matching row count.
func QueryPortsPage(scanID int64, liveOnly bool, filter string, limit, offset int) ([]Port, int, error) {
	return QueryPortsPageWithOpts(context.Background(), scanID, PageQueryOptions{
		LiveOnly:   liveOnly,
		Filter:     filter,
		Limit:      limit,
		Offset:     offset,
		KnownTotal: -1,
	})
}

// QueryPortsPageWithOpts returns a paginated slice of ports using sort, count cache, and keyset options.
func QueryPortsPageWithOpts(ctx context.Context, scanID int64, opts PageQueryOptions) ([]Port, int, error) {
	if DB == nil {
		return nil, 0, ErrDBNotInitialized
	}
	if opts.LiveOnly {
		if err := ensureTempLiveHostsCtx(ctx, scanID, false); err != nil {
			return nil, 0, err
		}
	}
	return executePagedQuery(ctx, buildPortsSpec(scanID, opts), opts)
}

// StreamPorts streams matching open ports row-by-row without buffering full slices in memory.
func StreamPorts(ctx context.Context, scanID int64, opts PageQueryOptions, fn func(Port) error) error {
	if DB == nil {
		return ErrDBNotInitialized
	}
	if opts.LiveOnly {
		if err := ensureTempLiveHostsCtx(ctx, scanID, false); err != nil {
			return err
		}
	}
	return executeStreamQuery(ctx, buildPortsSpec(scanID, opts), opts, fn)
}

// --- Tab 2: Vulnerabilities ---

const vulnSeverityOrderSQL = `CASE LOWER(TRIM(severity)) WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 WHEN 'info' THEN 5 ELSE 6 END`

func buildVulnsSpec(scanID int64, opts PageQueryOptions) pageQuerySpec[Vulnerability] {
	where := []string{"scan_id = ?"}
	args := []any{scanID}
	if opts.LiveOnly {
		where = append(where, `EXISTS (SELECT 1 FROM temp._live_hosts lh WHERE lh.scan_id = vulnerabilities.scan_id AND lh.host = vulnerabilities.norm_host)`)
	}
	if strings.TrimSpace(opts.Severity) != "" {
		var sevs []string
		seen := make(map[string]struct{})
		for _, part := range strings.Split(opts.Severity, ",") {
			s := strings.ToLower(strings.TrimSpace(part))
			if s == "" {
				continue
			}
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				sevs = append(sevs, s)
			}
		}
		if len(sevs) > 0 {
			placeholders := strings.Repeat("?,", len(sevs))
			where = append(where, "LOWER(TRIM(severity)) IN ("+placeholders[:len(placeholders)-1]+")")
			for _, s := range sevs {
				args = append(args, s)
			}
		}
	}
	if strings.TrimSpace(opts.Filter) != "" {
		pat := likePattern(opts.Filter)
		where = append(where, `(LOWER(severity) LIKE ? ESCAPE '\' OR LOWER(host) LIKE ? ESCAPE '\' OR LOWER(name) LIKE ? ESCAPE '\' OR LOWER(IFNULL(url, '')) LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat, pat, pat)
	}
	return pageQuerySpec[Vulnerability]{
		selectCols:  `id, scan_id, host, url, template_id, name, severity, description, matcher, evidence, created_at`,
		fromClause:  `vulnerabilities`,
		whereClause: strings.Join(where, " AND "),
		baseArgs:    args,
		orderByFn:   vulnsOrderBy,
		cursorPredFn: func(c *PageCursor, backward bool) (string, []any) {
			if backward {
				return `(` + vulnSeverityOrderSQL + ` < ? OR (` + vulnSeverityOrderSQL + ` = ? AND id < ?))`, []any{c.Int1, c.Int1, c.Int2}
			}
			return `(` + vulnSeverityOrderSQL + ` > ? OR (` + vulnSeverityOrderSQL + ` = ? AND id > ?))`, []any{c.Int1, c.Int1, c.Int2}
		},
		scanFn: scanSingleVulnRow,
		extractCursor: func(v Vulnerability) *PageCursor {
			return &PageCursor{Int1: int64(VulnSeverityRank(v.Severity)), Int2: v.ID}
		},
	}
}

func vulnsOrderBy(sortMode string, reverse bool) string {
	switch strings.ToLower(strings.TrimSpace(sortMode)) {
	case "host":
		return `LOWER(host) ASC, ` + vulnSeverityOrderSQL + ` ASC, id ASC`
	case "name":
		return `LOWER(name) ASC, ` + vulnSeverityOrderSQL + ` ASC, id ASC`
	case "grouped":
		return vulnSeverityOrderSQL + ` ASC, CASE WHEN TRIM(severity) = '' THEN 'unknown' ELSE LOWER(TRIM(severity)) END ASC, id ASC`
	default:
		if reverse {
			return vulnSeverityOrderSQL + ` DESC, id DESC`
		}
		return vulnSeverityOrderSQL + ` ASC, id ASC`
	}
}

// QueryVulnerabilitiesPage returns one paginated slice of vulnerabilities and total matching row count.
func QueryVulnerabilitiesPage(scanID int64, liveOnly bool, severity, filter string, limit, offset int) ([]Vulnerability, int, error) {
	return QueryVulnerabilitiesPageWithOpts(context.Background(), scanID, PageQueryOptions{
		LiveOnly:   liveOnly,
		Severity:   severity,
		Filter:     filter,
		Limit:      limit,
		Offset:     offset,
		KnownTotal: -1,
	})
}

// QueryVulnerabilitiesPageWithOpts returns a paginated slice of vulnerabilities using indexed norm_host filtering,
// count cache, sort mode, and keyset cursor navigation.
func QueryVulnerabilitiesPageWithOpts(ctx context.Context, scanID int64, opts PageQueryOptions) ([]Vulnerability, int, error) {
	if DB == nil {
		return nil, 0, ErrDBNotInitialized
	}
	if opts.LiveOnly {
		if err := ensureTempLiveHostsCtx(ctx, scanID, false); err != nil {
			return nil, 0, err
		}
	}
	return executePagedQuery(ctx, buildVulnsSpec(scanID, opts), opts)
}

// StreamVulnerabilities streams matching vulnerabilities row-by-row without buffering full slices in memory.
func StreamVulnerabilities(ctx context.Context, scanID int64, opts PageQueryOptions, fn func(Vulnerability) error) error {
	if DB == nil {
		return ErrDBNotInitialized
	}
	if opts.LiveOnly {
		if err := ensureTempLiveHostsCtx(ctx, scanID, false); err != nil {
			return err
		}
	}
	return executeStreamQuery(ctx, buildVulnsSpec(scanID, opts), opts, fn)
}

func scanSingleVulnRow(rows *sql.Rows) (Vulnerability, error) {
	var v Vulnerability
	var urlNull, templateID, desc, matcher, evidence sql.NullString
	if err := rows.Scan(
		&v.ID, &v.ScanID, &v.Host, &urlNull, &templateID,
		&v.Name, &v.Severity, &desc, &matcher, &evidence, &v.CreatedAt,
	); err != nil {
		return v, err
	}
	if urlNull.Valid {
		v.URL = urlNull.String
	}
	if templateID.Valid {
		v.TemplateID = templateID.String
	}
	if desc.Valid {
		v.Description = desc.String
	}
	if matcher.Valid {
		v.Matcher = matcher.String
	}
	if evidence.Valid {
		v.Evidence = evidence.String
	}
	return v, nil
}

// --- Tab 3: URLs ---

func buildURLsSpec(scanID int64, opts PageQueryOptions) pageQuerySpec[URL] {
	where := []string{"scan_id = ?"}
	args := []any{scanID}
	if opts.LiveOnly {
		where = append(where, `status_code > 0 AND TRIM(IFNULL(host, '')) != ''`)
	}
	if strings.TrimSpace(opts.Filter) != "" {
		pat := likePattern(opts.Filter)
		where = append(where, `(CAST(IFNULL(status_code, 0) AS TEXT) LIKE ? ESCAPE '\' OR LOWER(IFNULL(source, '')) LIKE ? ESCAPE '\' OR LOWER(url) LIKE ? ESCAPE '\' OR LOWER(IFNULL(title, '')) LIKE ? ESCAPE '\' OR LOWER(IFNULL(tech, '')) LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat, pat, pat, pat)
	}
	return pageQuerySpec[URL]{
		selectCols:  `id, scan_id, url, host, status_code, content_type, title, tech, source, created_at`,
		fromClause:  `urls`,
		whereClause: strings.Join(where, " AND "),
		baseArgs:    args,
		orderByFn:   urlsOrderBy,
		cursorPredFn: func(c *PageCursor, backward bool) (string, []any) {
			if backward {
				return `url < ?`, []any{c.Str1}
			}
			return `url > ?`, []any{c.Str1}
		},
		scanFn: scanURLRow,
		extractCursor: func(u URL) *PageCursor {
			return &PageCursor{Str1: u.URL, Int1: u.ID}
		},
	}
}

func urlsOrderBy(sortMode string, reverse bool) string {
	switch strings.ToLower(strings.TrimSpace(sortMode)) {
	case "status":
		return "IFNULL(status_code, 0) ASC, url ASC"
	case "source":
		return "LOWER(IFNULL(source, '')) ASC, url ASC"
	default:
		if reverse {
			return "url DESC"
		}
		return "url ASC"
	}
}

func scanURLRow(rows *sql.Rows) (URL, error) {
	var u URL
	var hostNull sql.NullString
	var statusCode sql.NullInt64
	var contentType, title, tech, source sql.NullString
	if err := rows.Scan(&u.ID, &u.ScanID, &u.URL, &hostNull, &statusCode, &contentType, &title, &tech, &source, &u.CreatedAt); err != nil {
		return u, err
	}
	if hostNull.Valid {
		u.Host = hostNull.String
	}
	if statusCode.Valid {
		u.StatusCode = int(statusCode.Int64)
	}
	if contentType.Valid {
		u.ContentType = contentType.String
	}
	if title.Valid {
		u.Title = title.String
	}
	if tech.Valid {
		u.Tech = tech.String
	}
	if source.Valid {
		u.Source = source.String
	}
	return u, nil
}

// QueryURLsPage returns one paginated slice of crawled URLs and total matching row count.
func QueryURLsPage(scanID int64, liveOnly bool, filter string, limit, offset int) ([]URL, int, error) {
	return QueryURLsPageWithOpts(context.Background(), scanID, PageQueryOptions{
		LiveOnly:   liveOnly,
		Filter:     filter,
		Limit:      limit,
		Offset:     offset,
		KnownTotal: -1,
	})
}

// QueryURLsPageWithOpts returns a paginated slice of URLs using sort, count cache, and keyset options.
func QueryURLsPageWithOpts(ctx context.Context, scanID int64, opts PageQueryOptions) ([]URL, int, error) {
	if DB == nil {
		return nil, 0, ErrDBNotInitialized
	}
	return executePagedQuery(ctx, buildURLsSpec(scanID, opts), opts)
}

// StreamURLs streams matching URLs row-by-row without buffering full slices in memory.
func StreamURLs(ctx context.Context, scanID int64, opts PageQueryOptions, fn func(URL) error) error {
	if DB == nil {
		return ErrDBNotInitialized
	}
	return executeStreamQuery(ctx, buildURLsSpec(scanID, opts), opts, fn)
}

// --- Tab 4: Endpoints ---

func buildEndpointsSpec(scanID int64, opts PageQueryOptions) pageQuerySpec[Endpoint] {
	where := []string{"scan_id = ?"}
	args := []any{scanID}
	if opts.LiveOnly {
		where = append(where, `EXISTS (SELECT 1 FROM temp._live_hosts lh WHERE lh.scan_id = endpoints.scan_id AND lh.host = endpoints.norm_host)`)
	}
	if strings.TrimSpace(opts.Filter) != "" {
		pat := likePattern(opts.Filter)
		where = append(where, `(LOWER(IFNULL(method, '')) LIKE ? ESCAPE '\' OR LOWER(IFNULL(source, '')) LIKE ? ESCAPE '\' OR LOWER(url) LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat, pat)
	}
	return pageQuerySpec[Endpoint]{
		selectCols:  `id, scan_id, url, host, method, source, created_at`,
		fromClause:  `endpoints`,
		whereClause: strings.Join(where, " AND "),
		baseArgs:    args,
		orderByFn:   endpointsOrderBy,
		cursorPredFn: func(c *PageCursor, backward bool) (string, []any) {
			if backward {
				return `(url < ? OR (url = ? AND id < ?))`, []any{c.Str1, c.Str1, c.Int1}
			}
			return `(url > ? OR (url = ? AND id > ?))`, []any{c.Str1, c.Str1, c.Int1}
		},
		scanFn: scanEndpointRow,
		extractCursor: func(e Endpoint) *PageCursor {
			return &PageCursor{Str1: e.URL, Int1: e.ID}
		},
	}
}

func endpointsOrderBy(sortMode string, reverse bool) string {
	switch strings.ToLower(strings.TrimSpace(sortMode)) {
	case "method":
		return "LOWER(IFNULL(method, 'get')) ASC, url ASC, id ASC"
	case "source":
		return "LOWER(IFNULL(source, '')) ASC, url ASC, id ASC"
	default:
		if reverse {
			return "url DESC, id DESC"
		}
		return "url ASC, id ASC"
	}
}

func scanEndpointRow(rows *sql.Rows) (Endpoint, error) {
	var e Endpoint
	var hostNull, methodNull, sourceNull sql.NullString
	if err := rows.Scan(&e.ID, &e.ScanID, &e.URL, &hostNull, &methodNull, &sourceNull, &e.CreatedAt); err != nil {
		return e, err
	}
	if hostNull.Valid {
		e.Host = hostNull.String
	}
	if methodNull.Valid {
		e.Method = methodNull.String
	}
	if sourceNull.Valid {
		e.Source = sourceNull.String
	}
	return e, nil
}

// QueryEndpointsPage returns one paginated slice of endpoints and total matching row count.
func QueryEndpointsPage(scanID int64, liveOnly bool, filter string, limit, offset int) ([]Endpoint, int, error) {
	return QueryEndpointsPageWithOpts(context.Background(), scanID, PageQueryOptions{
		LiveOnly:   liveOnly,
		Filter:     filter,
		Limit:      limit,
		Offset:     offset,
		KnownTotal: -1,
	})
}

// QueryEndpointsPageWithOpts returns a paginated slice of endpoints using sort, count cache, and keyset options.
func QueryEndpointsPageWithOpts(ctx context.Context, scanID int64, opts PageQueryOptions) ([]Endpoint, int, error) {
	if DB == nil {
		return nil, 0, ErrDBNotInitialized
	}
	if opts.LiveOnly {
		if err := ensureTempLiveHostsCtx(ctx, scanID, false); err != nil {
			return nil, 0, err
		}
	}
	return executePagedQuery(ctx, buildEndpointsSpec(scanID, opts), opts)
}

// StreamEndpoints streams matching endpoints row-by-row without buffering full slices in memory.
func StreamEndpoints(ctx context.Context, scanID int64, opts PageQueryOptions, fn func(Endpoint) error) error {
	if DB == nil {
		return ErrDBNotInitialized
	}
	if opts.LiveOnly {
		if err := ensureTempLiveHostsCtx(ctx, scanID, false); err != nil {
			return err
		}
	}
	return executeStreamQuery(ctx, buildEndpointsSpec(scanID, opts), opts, fn)
}

// --- Tab 5: ROI Targets ---

type roiRowEntry struct {
	roi        URLROI
	rankBucket int64
	rankSeq    int64
}

const roiSelectColumns = `r.rank_bucket, r.rank_seq, u.url, r.host, IFNULL(u.status_code, 0), IFNULL(u.title, ''), IFNULL(u.content_type, ''),
	IFNULL(u.source, ''), IFNULL(u.tech, ''), r.score, r.confidence, r.signal_count,
	r.attack_surfaces, r.reasons, r.endpoint_count, r.katana_count, r.gospider_count,
	r.linkfinder_count, r.ffuf_count, r.open_port_count, r.exact_vulns_json,
	r.host_vulns_json, r.is_parameterized, r.interesting_terms`

func buildROISpec(scanID int64, maxScore int, opts PageQueryOptions) pageQuerySpec[roiRowEntry] {
	where := []string{"u.scan_id = ?"}
	args := []any{scanID}
	if opts.LiveOnly {
		where = append(where, `IFNULL(u.status_code, 0) > 0 AND TRIM(r.host) != '' AND EXISTS (SELECT 1 FROM temp._live_hosts lh WHERE lh.scan_id = ? AND lh.host = r.host)`)
		args = append(args, scanID)
	}
	if strings.TrimSpace(opts.Filter) != "" {
		pat := likePattern(opts.Filter)
		where = append(where, `(CAST(r.score AS TEXT) LIKE ? ESCAPE '\' OR LOWER(r.confidence) LIKE ? ESCAPE '\' OR CAST(IFNULL(u.status_code, 0) AS TEXT) LIKE ? ESCAPE '\' OR LOWER(u.url) LIKE ? ESCAPE '\' OR LOWER(IFNULL(u.title, '')) LIKE ? ESCAPE '\' OR LOWER(REPLACE(r.attack_surfaces, char(10), ', ')) LIKE ? ESCAPE '\' OR LOWER(REPLACE(r.reasons, char(10), ' ')) LIKE ? ESCAPE '\' OR LOWER(REPLACE(r.interesting_terms, char(10), ' ')) LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat, pat, pat, pat, pat, pat, pat)
	}
	return pageQuerySpec[roiRowEntry]{
		selectCols:  roiSelectColumns,
		fromClause:  `temp._tui_roi r JOIN urls u ON u.id = r.url_id`,
		whereClause: strings.Join(where, " AND "),
		baseArgs:    args,
		orderByFn:   roiOrderBy,
		cursorPredFn: func(c *PageCursor, backward bool) (string, []any) {
			if backward {
				return `(r.rank_bucket < ? OR (r.rank_bucket = ? AND r.rank_seq < ?))`, []any{c.Int1, c.Int1, c.Int2}
			}
			return `(r.rank_bucket > ? OR (r.rank_bucket = ? AND r.rank_seq > ?))`, []any{c.Int1, c.Int1, c.Int2}
		},
		scanFn: func(rows *sql.Rows) (roiRowEntry, error) {
			return scanTempROIRowWithRank(rows, maxScore)
		},
		extractCursor: func(e roiRowEntry) *PageCursor {
			return &PageCursor{Int1: e.rankBucket, Int2: e.rankSeq}
		},
	}
}

func roiOrderBy(sortMode string, reverse bool) string {
	switch strings.ToLower(strings.TrimSpace(sortMode)) {
	case "score":
		return "r.score DESC, r.rank_bucket ASC, r.rank_seq ASC"
	case "status":
		return "IFNULL(u.status_code, 0) ASC, r.rank_bucket ASC, r.rank_seq ASC"
	default:
		if reverse {
			return "r.rank_bucket DESC, r.rank_seq DESC"
		}
		return "r.rank_bucket ASC, r.rank_seq ASC"
	}
}

func scanTempROIRowWithRank(rows *sql.Rows, maxScore int) (roiRowEntry, error) {
	var entry roiRowEntry
	var techRaw, surfacesRaw, reasonsRaw, exactJSON, hostJSON, termsRaw string
	var isParam int
	if err := rows.Scan(
		&entry.rankBucket, &entry.rankSeq,
		&entry.roi.URL, &entry.roi.Host, &entry.roi.StatusCode, &entry.roi.Title, &entry.roi.ContentType,
		&entry.roi.Source, &techRaw, &entry.roi.Score, &entry.roi.Confidence, &entry.roi.SignalCount,
		&surfacesRaw, &reasonsRaw, &entry.roi.EndpointCount, &entry.roi.KatanaCount, &entry.roi.GoSpiderCount,
		&entry.roi.LinkFinderCount, &entry.roi.FfufCount, &entry.roi.OpenPortCount, &exactJSON,
		&hostJSON, &isParam, &termsRaw,
	); err != nil {
		return entry, err
	}
	if maxScore > 0 {
		entry.roi.NormalizedScore = (entry.roi.Score * 100) / maxScore
	}
	entry.roi.Tech = parseTechList(techRaw)
	entry.roi.IsParameterized = isParam != 0
	entry.roi.AttackSurfaces = splitNonEmptyLines(surfacesRaw)
	entry.roi.Reasons = splitNonEmptyLines(reasonsRaw)
	entry.roi.InterestingTerms = splitNonEmptyLines(termsRaw)
	if exactJSON != "" {
		_ = json.Unmarshal([]byte(exactJSON), &entry.roi.ExactVulnCounts)
	}
	if hostJSON != "" {
		_ = json.Unmarshal([]byte(hostJSON), &entry.roi.HostVulnCounts)
	}
	return entry, nil
}

// QueryROIPage returns one paginated slice of ranked URLROI records and total matching row count.
// Ranking scores are computed in bounded keyset chunks into SQLite temp storage so large scans
// do not hold full URL/ROI slices in Go memory.
func QueryROIPage(scanID int64, liveOnly bool, filter string, limit, offset int) ([]URLROI, int, error) {
	return QueryROIPageWithOpts(context.Background(), scanID, PageQueryOptions{
		LiveOnly:   liveOnly,
		Filter:     filter,
		Limit:      limit,
		Offset:     offset,
		KnownTotal: -1,
	})
}

// QueryROIPageWithOpts returns a paginated slice of ranked URLROI records using sort, count cache, and keyset options.
func QueryROIPageWithOpts(ctx context.Context, scanID int64, opts PageQueryOptions) ([]URLROI, int, error) {
	if DB == nil {
		return nil, 0, ErrDBNotInitialized
	}
	maxScore, err := ensureTempROICtx(ctx, scanID)
	if err != nil {
		return nil, 0, err
	}
	if opts.LiveOnly {
		if err := ensureTempLiveHostsCtx(ctx, scanID, false); err != nil {
			return nil, 0, err
		}
	}

	entries, total, err := executePagedQuery(ctx, buildROISpec(scanID, maxScore, opts), opts)
	if err != nil || len(entries) == 0 {
		return nil, total, err
	}
	results := make([]URLROI, len(entries))
	for i, e := range entries {
		results[i] = e.roi
	}
	return results, total, nil
}

// StreamROI streams matching ROI-ranked URLs row-by-row without buffering full slices in memory.
func StreamROI(ctx context.Context, scanID int64, opts PageQueryOptions, fn func(URLROI) error) error {
	if DB == nil {
		return ErrDBNotInitialized
	}
	maxScore, err := ensureTempROICtx(ctx, scanID)
	if err != nil {
		return err
	}
	if opts.LiveOnly {
		if err := ensureTempLiveHostsCtx(ctx, scanID, false); err != nil {
			return err
		}
	}
	return executeStreamQuery(ctx, buildROISpec(scanID, maxScore, opts), opts, func(e roiRowEntry) error {
		return fn(e.roi)
	})
}

// StreamFilteredLinks streams formatted target links for any category tab (0..5) using the active filters.
func StreamFilteredLinks(ctx context.Context, tabIdx int, scanID int64, opts PageQueryOptions, fn func(string) error) error {
	switch tabIdx {
	case 0:
		return StreamSubdomains(ctx, scanID, opts, func(s Subdomain) error {
			if link := strings.TrimSpace(s.Domain); link != "" {
				return fn(link)
			}
			return nil
		})
	case 1:
		return StreamPorts(ctx, scanID, opts, func(p Port) error {
			if link := FormatPortTarget(p); link != "" {
				return fn(link)
			}
			return nil
		})
	case 2:
		return StreamVulnerabilities(ctx, scanID, opts, func(v Vulnerability) error {
			if u := strings.TrimSpace(v.URL); u != "" {
				return fn(u)
			}
			if h := strings.TrimSpace(v.Host); h != "" {
				return fn(h)
			}
			return nil
		})
	case 3:
		return StreamURLs(ctx, scanID, opts, func(u URL) error {
			if link := strings.TrimSpace(u.URL); link != "" {
				return fn(link)
			}
			return nil
		})
	case 4:
		return StreamEndpoints(ctx, scanID, opts, func(e Endpoint) error {
			if link := strings.TrimSpace(e.URL); link != "" {
				return fn(link)
			}
			return nil
		})
	case 5:
		return StreamROI(ctx, scanID, opts, func(r URLROI) error {
			if link := strings.TrimSpace(r.URL); link != "" {
				return fn(link)
			}
			return nil
		})
	default:
		return fmt.Errorf("unknown query tab index: %d", tabIdx)
	}
}

func splitNonEmptyLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func ensureTempROICtx(ctx context.Context, scanID int64) (int, error) {
	if _, err := DB.ExecContext(ctx, `
		CREATE TEMP TABLE IF NOT EXISTS _tui_roi_meta (
			scan_id INTEGER PRIMARY KEY,
			version INTEGER NOT NULL,
			max_score INTEGER NOT NULL
		);
	`); err != nil {
		return 0, err
	}

	curVer := dataVersion.Load()
	var cachedVer uint64
	var cachedMax int
	if err := DB.QueryRowContext(ctx, `SELECT version, max_score FROM temp._tui_roi_meta WHERE scan_id = ?`, scanID).Scan(&cachedVer, &cachedMax); err == nil && cachedVer == curVer {
		return cachedMax, nil
	}

	scoreCtx, err := loadROIScoringContext(scanID)
	if err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	// Invalidate cached ROI metadata before resetting temp._tui_roi so an
	// aborted or cancelled rebuild cannot leave stale metadata matching an empty/partial table.
	if _, err := DB.ExecContext(ctx, `DELETE FROM temp._tui_roi_meta`); err != nil {
		return 0, err
	}

	if err := resetTempROITableCtx(ctx); err != nil {
		return 0, err
	}

	maxScore, err := populateTempROIScoresCtx(ctx, scanID, scoreCtx)
	if err != nil {
		return 0, err
	}
	if err := rankAndDiversifyTempROICtx(ctx); err != nil {
		return 0, err
	}
	if _, err := DB.ExecContext(ctx, `INSERT INTO temp._tui_roi_meta (scan_id, version, max_score) VALUES (?, ?, ?)`, scanID, curVer, maxScore); err != nil {
		return 0, err
	}
	return maxScore, nil
}

func resetTempROITableCtx(ctx context.Context) error {
	_, err := DB.ExecContext(ctx, `
		DROP TABLE IF EXISTS temp._tui_roi;
		CREATE TEMP TABLE _tui_roi (
			url_id INTEGER PRIMARY KEY,
			url TEXT NOT NULL,
			host TEXT NOT NULL,
			score INTEGER NOT NULL,
			confidence TEXT NOT NULL,
			signal_count INTEGER NOT NULL,
			attack_surfaces TEXT NOT NULL,
			reasons TEXT NOT NULL,
			endpoint_count INTEGER NOT NULL,
			katana_count INTEGER NOT NULL,
			gospider_count INTEGER NOT NULL,
			linkfinder_count INTEGER NOT NULL,
			ffuf_count INTEGER NOT NULL,
			open_port_count INTEGER NOT NULL,
			exact_vulns_json TEXT NOT NULL,
			host_vulns_json TEXT NOT NULL,
			is_parameterized INTEGER NOT NULL,
			interesting_terms TEXT NOT NULL,
			rank_bucket INTEGER NOT NULL DEFAULT 0,
			rank_seq INTEGER NOT NULL DEFAULT 0
		);
	`)
	return err
}

func populateTempROIScoresCtx(ctx context.Context, scanID int64, scoreCtx *roiScoringContext) (int, error) {
	var lastID int64
	maxScore := 0
	const chunkSize = 2000

	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		chunk, err := fetchURLChunk(scanID, lastID, chunkSize)
		if err != nil {
			return 0, err
		}
		if len(chunk) == 0 {
			break
		}

		chunkMax, err := insertTempROIChunkCtx(ctx, chunk, scoreCtx)
		if err != nil {
			return 0, err
		}
		if chunkMax > maxScore {
			maxScore = chunkMax
		}
		lastID = chunk[len(chunk)-1].ID
		if len(chunk) < chunkSize {
			break
		}
	}
	return maxScore, nil
}

func insertTempROIChunkCtx(ctx context.Context, chunk []URL, scoreCtx *roiScoringContext) (int, error) {
	tx, err := DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO temp._tui_roi (
			url_id, url, host, score, confidence, signal_count,
			attack_surfaces, reasons, endpoint_count, katana_count, gospider_count,
			linkfinder_count, ffuf_count, open_port_count, exact_vulns_json,
			host_vulns_json, is_parameterized, interesting_terms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()

	maxScore := 0
	for _, u := range chunk {
		roi := scoreURLWithContext(u, scoreCtx)
		if roi.Score > maxScore {
			maxScore = roi.Score
		}
		exactJSON := encodeCountMap(roi.ExactVulnCounts)
		hostJSON := encodeCountMap(roi.HostVulnCounts)
		isParam := 0
		if roi.IsParameterized {
			isParam = 1
		}
		if _, err := stmt.ExecContext(
			ctx,
			u.ID, roi.URL, roi.Host, roi.Score, roi.Confidence, roi.SignalCount,
			strings.Join(roi.AttackSurfaces, "\n"), strings.Join(roi.Reasons, "\n"),
			roi.EndpointCount, roi.KatanaCount, roi.GoSpiderCount,
			roi.LinkFinderCount, roi.FfufCount, roi.OpenPortCount,
			exactJSON, hostJSON, isParam, strings.Join(roi.InterestingTerms, "\n"),
		); err != nil {
			return 0, fmt.Errorf("insert temp roi %d: %w", u.ID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return maxScore, nil
}

func encodeCountMap(m map[string]int) string {
	if len(m) == 0 {
		return ""
	}
	b, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	return string(b)
}

type roiSortKey struct {
	urlID int64
	host  string
}

func rankAndDiversifyTempROICtx(ctx context.Context) error {
	if _, err := DB.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS temp.idx_tui_roi_sort ON _tui_roi(score DESC, endpoint_count DESC, url ASC)`); err != nil {
		return err
	}

	hostCount := make(map[string]int)
	primarySeq := 0
	deferredSeq := 0
	offset := 0
	const chunkSize = 2000

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		keys, err := fetchTempROISortChunkCtx(ctx, chunkSize, offset)
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			break
		}

		if err := applyTempROIDiversityChunkCtx(ctx, keys, hostCount, &primarySeq, &deferredSeq); err != nil {
			return err
		}
		offset += len(keys)
		if len(keys) < chunkSize {
			break
		}
	}

	_, err := DB.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS temp.idx_tui_roi_rank ON _tui_roi(rank_bucket ASC, rank_seq ASC)`)
	return err
}

func fetchTempROISortChunkCtx(ctx context.Context, limit, offset int) ([]roiSortKey, error) {
	rows, err := DB.QueryContext(
		ctx,
		`SELECT url_id, host FROM temp._tui_roi ORDER BY score DESC, endpoint_count DESC, url ASC LIMIT ? OFFSET ?`,
		limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	keys := make([]roiSortKey, 0, limit)
	for rows.Next() {
		var k roiSortKey
		if err := rows.Scan(&k.urlID, &k.host); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func applyTempROIDiversityChunkCtx(ctx context.Context, keys []roiSortKey, hostCount map[string]int, primarySeq, deferredSeq *int) error {
	tx, err := DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `UPDATE temp._tui_roi SET rank_bucket = ?, rank_seq = ? WHERE url_id = ?`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, k := range keys {
		hostCount[k.host]++
		bucket := 0
		var seq int
		if hostCount[k.host] <= 3 {
			*primarySeq++
			seq = *primarySeq
		} else {
			bucket = 1
			*deferredSeq++
			seq = *deferredSeq
		}
		if _, err := stmt.ExecContext(ctx, bucket, seq, k.urlID); err != nil {
			return err
		}
	}
	return tx.Commit()
}
