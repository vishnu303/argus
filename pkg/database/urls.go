package database

import (
	"database/sql"
	"encoding/json"
	"net"
	neturl "net/url"
	"sort"
	"strings"
)

const urlUpsertSQL = `INSERT INTO urls (scan_id, url, host, status_code, content_type, title, tech, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(scan_id, url) DO UPDATE SET
		host = CASE WHEN IFNULL(urls.host, '') = '' THEN excluded.host ELSE urls.host END,
		source = CASE
			WHEN IFNULL(urls.source, '') = '' THEN excluded.source
			WHEN excluded.source = '' OR INSTR(',' || IFNULL(urls.source, '') || ',', ',' || excluded.source || ',') > 0 THEN urls.source
			ELSE urls.source || ',' || excluded.source
		END,
		status_code = CASE WHEN excluded.status_code > 0 AND IFNULL(urls.status_code, 0) = 0 THEN excluded.status_code ELSE urls.status_code END,
		content_type = CASE WHEN excluded.content_type != '' AND IFNULL(urls.content_type, '') = '' THEN excluded.content_type ELSE urls.content_type END,
		title = CASE WHEN excluded.title != '' AND IFNULL(urls.title, '') = '' THEN excluded.title ELSE urls.title END,
		tech = CASE WHEN excluded.tech != '' AND IFNULL(urls.tech, '') = '' THEN excluded.tech ELSE urls.tech END`

// extractHostFromURL extracts a lowercase hostname from an absolute URL or
// explicit authority/host:port string, returning "" for relative paths.
func extractHostFromURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") ||
		strings.HasPrefix(s, "../") || strings.HasPrefix(s, "?") || strings.HasPrefix(s, "#") {
		return ""
	}
	if strings.Contains(s, "://") {
		if parsed, err := neturl.Parse(s); err == nil {
			return strings.ToLower(parsed.Hostname())
		}
		return ""
	}
	// Only treat schemeless strings as host authority when the leading segment
	// is an explicit host:port, localhost, or IP (never bare relative paths like "api/v1/users").
	auth := s
	if idx := strings.IndexAny(auth, "/?#"); idx >= 0 {
		auth = auth[:idx]
	}
	if strings.Contains(auth, ":") || strings.EqualFold(auth, "localhost") || net.ParseIP(auth) != nil {
		if parsed, err := neturl.Parse("https://" + s); err == nil {
			return strings.ToLower(parsed.Hostname())
		}
	}
	return ""
}

// URL operations

// AddURL inserts or upserts a single URL record for a scan.
func AddURL(scanID int64, rec URLRecord) error {
	if DB == nil {
		return ErrDBNotInitialized
	}

	host := extractHostFromURL(rec.RawURL)

	_, err := DB.Exec(
		urlUpsertSQL,
		scanID, rec.RawURL, host, rec.StatusCode, rec.ContentType, rec.Title, rec.Tech, rec.Source,
	)
	if err == nil {
		bumpDataVersion()
	}
	return err
}

// AddURLsBatch inserts multiple URLs in a single transaction for performance.
// It uses the same upsert logic as AddURL but avoids per-row fsync overhead.
func AddURLsBatch(scanID int64, records []URLRecord) (int, error) {
	if DB == nil {
		return 0, ErrDBNotInitialized
	}
	if len(records) == 0 {
		return 0, nil
	}

	tx, err := DB.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.Prepare(urlUpsertSQL)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()

	count := 0
	for _, r := range records {
		if strings.TrimSpace(r.RawURL) == "" {
			continue
		}
		host := extractHostFromURL(r.RawURL)
		res, execErr := stmt.Exec(
			scanID, r.RawURL, host, r.StatusCode, r.ContentType, r.Title, r.Tech, r.Source,
		)
		if execErr != nil {
			return 0, execErr
		}
		if ra, raErr := res.RowsAffected(); raErr == nil {
			count += int(ra)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	bumpDataVersion()
	return count, nil
}

func GetURLs(scanID int64) ([]URL, error) {
	if DB == nil {
		return nil, ErrDBNotInitialized
	}
	rows, err := DB.Query(
		`SELECT id, scan_id, url, host, status_code, content_type, title, tech, source, created_at 
		 FROM urls WHERE scan_id = ? ORDER BY url`,
		scanID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var urls []URL
	for rows.Next() {
		var u URL
		var hostNull sql.NullString
		var statusCode sql.NullInt64
		var contentType, title, tech, source sql.NullString
		if err := rows.Scan(&u.ID, &u.ScanID, &u.URL, &hostNull, &statusCode, &contentType, &title, &tech, &source, &u.CreatedAt); err != nil {
			return nil, err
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
		urls = append(urls, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return urls, nil
}

// TechCount holds a detected technology name and its occurrence count for a scan.
type TechCount struct {
	Name  string
	Count int
}

// GetTopTechnologies computes the top detected technologies for a scan by
// streaming only non-empty tech columns without loading full URL records.
func GetTopTechnologies(scanID int64, limit int) ([]TechCount, error) {
	if DB == nil {
		return nil, ErrDBNotInitialized
	}
	rows, err := DB.Query(
		`SELECT tech FROM urls WHERE scan_id = ? AND tech IS NOT NULL AND TRIM(tech) != ''`,
		scanID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	techCounts := make(map[string]int)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var techs []string
		if err := json.Unmarshal([]byte(raw), &techs); err == nil {
			for _, t := range techs {
				t = strings.TrimSpace(t)
				if t != "" {
					techCounts[t]++
				}
			}
			continue
		}
		for _, t := range strings.Split(raw, ",") {
			t = strings.TrimSpace(t)
			if t != "" {
				techCounts[t]++
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	list := make([]TechCount, 0, len(techCounts))
	for name, count := range techCounts {
		list = append(list, TechCount{Name: name, Count: count})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Count != list[j].Count {
			return list[i].Count > list[j].Count
		}
		return list[i].Name < list[j].Name
	})
	if limit > 0 && len(list) > limit {
		list = list[:limit]
	}
	return list, nil
}
