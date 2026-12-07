package database

import (
	"fmt"
	"strings"
)

// ─────────────────────────────────────────────────────────────
// GF / Secret Match persistence — stores which URLs matched secret/gf patterns
// ─────────────────────────────────────────────────────────────

// GFMatch holds URL and pattern match details.
type GFMatch struct {
	URL      string
	Pattern  string
	Status   string // confirmed | invalid | unverified
	Evidence string // optional redacted match context
}

// InsertGFMatches stores pattern matches for a scan and upgrades verification
// status on conflict ("unverified" -> "confirmed"/"invalid"; "confirmed" is sticky).
func InsertGFMatches(scanID int64, matches []GFMatch) error {
	if DB == nil {
		return ErrDBNotInitialized
	}
	if len(matches) == 0 {
		return nil
	}
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.Prepare(`
		INSERT INTO gf_matches (scan_id, url, pattern, confirmed, evidence) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(scan_id, url, pattern) DO UPDATE SET
			confirmed = CASE
				WHEN excluded.confirmed = 'confirmed' THEN 'confirmed'
				WHEN excluded.confirmed = 'invalid' AND gf_matches.confirmed != 'confirmed' THEN 'invalid'
				ELSE gf_matches.confirmed
			END,
			evidence = CASE
				WHEN TRIM(COALESCE(excluded.evidence, '')) = '' THEN gf_matches.evidence
				WHEN TRIM(COALESCE(gf_matches.evidence, '')) = '' THEN excluded.evidence
				WHEN instr(gf_matches.evidence, excluded.evidence) > 0 THEN gf_matches.evidence
				ELSE gf_matches.evidence || ' | ' || excluded.evidence
			END`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, m := range matches {
		urlStr := strings.TrimSpace(m.URL)
		patternStr := strings.TrimSpace(m.Pattern)
		if urlStr == "" || patternStr == "" {
			continue
		}
		status := m.Status
		if status == "" {
			status = "unverified"
		}
		ev := strings.TrimSpace(m.Evidence)
		if _, err := stmt.Exec(scanID, urlStr, patternStr, status, ev); err != nil {
			return fmt.Errorf("failed to insert gf match for %q pattern %q: %w", urlStr, patternStr, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	bumpDataVersion()
	return nil
}

// GFMatchResult holds a pattern match with its validation status.
type GFMatchResult struct {
	Pattern  string
	Status   string // confirmed | invalid | unverified
	Evidence string
}

// GetGFMatchesByScan returns all gf pattern matches for a scan, grouped by URL.
// The returned map keys are raw URLs; the values are slices of GFMatchResult
// containing pattern names and validation status.
func GetGFMatchesByScan(scanID int64) (map[string][]GFMatchResult, error) {
	if DB == nil {
		return nil, ErrDBNotInitialized
	}
	rows, err := DB.Query(`SELECT url, pattern, confirmed, COALESCE(evidence, '') FROM gf_matches WHERE scan_id = ?`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make(map[string][]GFMatchResult)
	for rows.Next() {
		var u, pattern, status, evidence string
		if err := rows.Scan(&u, &pattern, &status, &evidence); err != nil {
			return nil, err
		}
		result[u] = append(result[u], GFMatchResult{Pattern: pattern, Status: status, Evidence: evidence})
	}
	return result, rows.Err()
}

// ─────────────────────────────────────────────────────────────
// JS Secret host flagging
// ─────────────────────────────────────────────────────────────

// MarkHostsJSSecrets flags the given hosts as having exposed secrets in their
// JavaScript files. If a host_metadata row doesn't exist yet, one is created.
func MarkHostsJSSecrets(scanID int64, hosts []string) error {
	if DB == nil {
		return ErrDBNotInitialized
	}
	if len(hosts) == 0 {
		return nil
	}
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for _, host := range hosts {
		host = strings.TrimSpace(strings.ToLower(host))
		if host == "" {
			continue
		}
		// Ensure a row exists, then update the flag
		if _, err := tx.Exec(`INSERT OR IGNORE INTO host_metadata (scan_id, host) VALUES (?, ?)`, scanID, host); err != nil {
			return fmt.Errorf("failed to insert host_metadata for %q: %w", host, err)
		}
		if _, err := tx.Exec(`UPDATE host_metadata SET has_js_secrets = TRUE, updated_at = CURRENT_TIMESTAMP WHERE scan_id = ? AND host = ?`, scanID, host); err != nil {
			return fmt.Errorf("failed to flag JS secrets for %q: %w", host, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	bumpDataVersion()
	return nil
}
