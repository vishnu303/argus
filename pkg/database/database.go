package database

import (
	"database/sql"
	"fmt"
	"net"
	neturl "net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"github.com/vishnu303/argus/pkg/paths"
)

// DB is the global database connection
var DB *sql.DB

// dataVersion is incremented on scan data mutations and DB lifecycle transitions
// so per-connection temp caches automatically refresh without manual invalidation.
var dataVersion atomic.Uint64

func bumpDataVersion() {
	dataVersion.Add(1)
}

// CurrentDataVersion returns the monotonic mutation counter used for cache validation.
func CurrentDataVersion() uint64 {
	return dataVersion.Load()
}

// NormalizeHostKey normalizes a host, host:port, or URL string to a lowercase hostname/IP.
func NormalizeHostKey(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}
	if strings.Contains(host, "://") {
		if parsed, err := neturl.Parse(host); err == nil {
			host = parsed.Hostname()
		}
	}
	if strings.Contains(host, ":") {
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	return strings.TrimSpace(host)
}

// ErrDBNotInitialized is returned when a database operation is attempted but the database has not been initialized.
var ErrDBNotInitialized = fmt.Errorf("database not initialized")

// Models

type Scan struct {
	ID          int64      `json:"id"`
	Target      string     `json:"target"`
	Type        string     `json:"type"`   // wildcard, company
	Status      string     `json:"status"` // running, completed, failed, cancelled
	StartedAt   time.Time  `json:"started_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	ResultDir   string     `json:"result_dir"`
	Config      string     `json:"config"` // JSON config used
}

type Subdomain struct {
	ID        int64     `json:"id"`
	ScanID    int64     `json:"scan_id"`
	Domain    string    `json:"domain"`
	Source    string    `json:"source"` // subfinder, assetfinder, etc.
	IsLive    bool      `json:"is_live"`
	IPAddress string    `json:"ip_address,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type Port struct {
	ID        int64     `json:"id"`
	ScanID    int64     `json:"scan_id"`
	Host      string    `json:"host"`
	Port      int       `json:"port"`
	Protocol  string    `json:"protocol"`
	Service   string    `json:"service,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type URL struct {
	ID          int64     `json:"id"`
	ScanID      int64     `json:"scan_id"`
	URL         string    `json:"url"`
	Host        string    `json:"host"`
	StatusCode  int       `json:"status_code,omitempty"`
	ContentType string    `json:"content_type,omitempty"`
	Title       string    `json:"title,omitempty"`
	Tech        string    `json:"tech,omitempty"` // JSON array of technologies
	Source      string    `json:"source"`         // httpx, katana, waybackurls
	CreatedAt   time.Time `json:"created_at"`
}

type Vulnerability struct {
	ID          int64     `json:"id"`
	ScanID      int64     `json:"scan_id"`
	Host        string    `json:"host"`
	URL         string    `json:"url,omitempty"`
	TemplateID  string    `json:"template_id"`
	Name        string    `json:"name"`
	Severity    string    `json:"severity"` // info, low, medium, high, critical
	Description string    `json:"description,omitempty"`
	Matcher     string    `json:"matcher,omitempty"`
	Evidence    string    `json:"evidence,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

type Endpoint struct {
	ID        int64     `json:"id"`
	ScanID    int64     `json:"scan_id"`
	URL       string    `json:"url"`
	Host      string    `json:"host"`
	Method    string    `json:"method,omitempty"`
	Source    string    `json:"source"` // golinkfinder, katana, gospider, etc.
	CreatedAt time.Time `json:"created_at"`
}

// Initialize opens or creates the database
func Initialize(dbPath string) error {
	// Ensure directory exists
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create db directory: %w", err)
	}

	var err error
	// modernc.org/sqlite registers the "sqlite" driver. Pragmas are applied
	// via separate exec statements below (the mattn-style query-string
	// "_journal_mode=..." syntax is not supported by modernc).
	DB, err = sql.Open("sqlite", dbPath)
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}

	// SQLite is single-writer. Capping to one open connection prevents
	// "database is locked" errors when concurrent goroutines (parallel scan
	// steps) all issue writes at the same time. WAL handles concurrent reads fine.
	DB.SetMaxOpenConns(1)
	DB.SetMaxIdleConns(1)

	// Apply WAL + busy_timeout pragmas (CGO-free driver does not parse them
	// from the DSN query string).
	if _, err := DB.Exec("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;"); err != nil {
		return fmt.Errorf("failed to apply sqlite pragmas: %w", err)
	}

	// Create tables
	if err := createTables(); err != nil {
		return fmt.Errorf("failed to create tables: %w", err)
	}

	// Best-effort database file permissions Chmod to 0600
	_ = os.Chmod(dbPath, 0600)
	bumpDataVersion()

	return nil
}

// Foreign-key constraints are declared for documentation but NOT enforced (PRAGMA foreign_keys is off by default in SQLite and not enabled here). DeleteScan performs explicit child-first deletes. Do not rely on FK enforcement for orphan prevention.
func createTables() error {
	schema := `
	CREATE TABLE IF NOT EXISTS scans (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		target TEXT NOT NULL,
		type TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'running',
		started_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		completed_at DATETIME,
		result_dir TEXT,
		config TEXT
	);

	CREATE TABLE IF NOT EXISTS subdomains (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		domain TEXT NOT NULL,
		source TEXT,
		is_live BOOLEAN DEFAULT FALSE,
		ip_address TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (scan_id) REFERENCES scans(id),
		UNIQUE(scan_id, domain)
	);

	CREATE TABLE IF NOT EXISTS ports (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		host TEXT NOT NULL,
		norm_host TEXT,
		port INTEGER NOT NULL,
		protocol TEXT DEFAULT 'tcp',
		service TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (scan_id) REFERENCES scans(id),
		UNIQUE(scan_id, host, port, protocol)
	);

	CREATE TABLE IF NOT EXISTS urls (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		url TEXT NOT NULL,
		host TEXT,
		status_code INTEGER,
		content_type TEXT,
		title TEXT,
		tech TEXT,
		source TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (scan_id) REFERENCES scans(id),
		UNIQUE(scan_id, url)
	);

	CREATE TABLE IF NOT EXISTS host_metadata (
		scan_id INTEGER NOT NULL,
		host TEXT NOT NULL,
		base_url TEXT,
		headers_json TEXT,
		has_csp BOOLEAN DEFAULT FALSE,
		has_cache_headers BOOLEAN DEFAULT FALSE,
		login_surface BOOLEAN DEFAULT FALSE,
		response_bytes INTEGER DEFAULT 0,
		ssl_expired BOOLEAN DEFAULT FALSE,
		ssl_self_signed BOOLEAN DEFAULT FALSE,
		ssl_mismatch BOOLEAN DEFAULT FALSE,
		weak_tls BOOLEAN DEFAULT FALSE,
		has_js_secrets BOOLEAN DEFAULT FALSE,
		cors_wildcard BOOLEAN DEFAULT FALSE,
		has_insecure_cookies BOOLEAN DEFAULT FALSE,
		has_session_cookie BOOLEAN DEFAULT FALSE,
		has_dangerous_methods BOOLEAN DEFAULT FALSE,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (scan_id, host),
		FOREIGN KEY (scan_id) REFERENCES scans(id)
	);

	CREATE TABLE IF NOT EXISTS url_metadata (
		scan_id INTEGER NOT NULL,
		url TEXT NOT NULL,
		host TEXT,
		headers_json TEXT,
		has_csp BOOLEAN DEFAULT FALSE,
		has_cache_headers BOOLEAN DEFAULT FALSE,
		login_surface BOOLEAN DEFAULT FALSE,
		response_bytes INTEGER DEFAULT 0,
		form_count INTEGER DEFAULT 0,
		has_file_upload BOOLEAN DEFAULT FALSE,
		hidden_input_count INTEGER DEFAULT 0,
		param_count INTEGER DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (scan_id, url),
		FOREIGN KEY (scan_id) REFERENCES scans(id)
	);

	CREATE TABLE IF NOT EXISTS vulnerabilities (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		host TEXT NOT NULL,
		norm_host TEXT,
		url TEXT,
		template_id TEXT,
		name TEXT NOT NULL,
		severity TEXT NOT NULL,
		description TEXT,
		matcher TEXT,
		evidence TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (scan_id) REFERENCES scans(id)
	);

	CREATE TABLE IF NOT EXISTS endpoints (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		url TEXT NOT NULL,
		host TEXT,
		norm_host TEXT,
		method TEXT,
		source TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (scan_id) REFERENCES scans(id),
		UNIQUE(scan_id, url, method)
	);

	CREATE TABLE IF NOT EXISTS gf_matches (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		url TEXT NOT NULL,
		pattern TEXT NOT NULL,
		confirmed TEXT NOT NULL DEFAULT 'unverified',
		evidence TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (scan_id) REFERENCES scans(id),
		UNIQUE(scan_id, url, pattern)
	);

	CREATE INDEX IF NOT EXISTS idx_subdomains_scan ON subdomains(scan_id);
	CREATE INDEX IF NOT EXISTS idx_subdomains_domain ON subdomains(domain);
	CREATE INDEX IF NOT EXISTS idx_ports_scan ON ports(scan_id);
	CREATE INDEX IF NOT EXISTS idx_urls_scan ON urls(scan_id);
	CREATE INDEX IF NOT EXISTS idx_urls_host ON urls(host);
	CREATE INDEX IF NOT EXISTS idx_host_metadata_scan ON host_metadata(scan_id);
	CREATE INDEX IF NOT EXISTS idx_url_metadata_scan ON url_metadata(scan_id);
	CREATE INDEX IF NOT EXISTS idx_vulns_scan ON vulnerabilities(scan_id);
	CREATE INDEX IF NOT EXISTS idx_vulns_severity ON vulnerabilities(severity);
	CREATE UNIQUE INDEX IF NOT EXISTS idx_vulns_unique ON vulnerabilities(scan_id, host, IFNULL(template_id, ''), IFNULL(url, ''));
	CREATE INDEX IF NOT EXISTS idx_endpoints_scan ON endpoints(scan_id);
	CREATE INDEX IF NOT EXISTS idx_endpoints_host ON endpoints(host);
	CREATE INDEX IF NOT EXISTS idx_gf_matches_scan ON gf_matches(scan_id);
	CREATE INDEX IF NOT EXISTS idx_scans_target   ON scans(target);
	`

	_, err := DB.Exec(schema)
	if err != nil {
		return err
	}
	return migrateSchema()
}

// migrateSchema applies incremental schema changes for existing databases.
func migrateSchema() error {
	alters := []string{
		`ALTER TABLE gf_matches ADD COLUMN confirmed TEXT NOT NULL DEFAULT 'unverified'`,
		`ALTER TABLE gf_matches ADD COLUMN evidence TEXT`,
		`ALTER TABLE ports ADD COLUMN norm_host TEXT`,
		`ALTER TABLE vulnerabilities ADD COLUMN norm_host TEXT`,
		`ALTER TABLE endpoints ADD COLUMN norm_host TEXT`,
	}
	for _, stmt := range alters {
		if _, err := DB.Exec(stmt); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return err
		}
	}

	if err := backfillNormalizedHosts(); err != nil {
		return err
	}

	postMigrationIndexes := `
	CREATE INDEX IF NOT EXISTS idx_ports_scan_norm_host ON ports(scan_id, norm_host);
	CREATE INDEX IF NOT EXISTS idx_vulns_scan_norm_host ON vulnerabilities(scan_id, norm_host);
	CREATE INDEX IF NOT EXISTS idx_vulns_scan_sev_id ON vulnerabilities(scan_id, severity, id);
	CREATE INDEX IF NOT EXISTS idx_endpoints_scan_norm_host ON endpoints(scan_id, norm_host);
	`
	_, err := DB.Exec(postMigrationIndexes)
	return err
}

func backfillNormalizedHosts() error {
	if err := backfillTableNormalizedHosts(
		`SELECT id, host FROM ports WHERE norm_host IS NULL AND id > ? ORDER BY id LIMIT ?`,
		`UPDATE ports SET norm_host = ? WHERE id = ?`,
	); err != nil {
		return err
	}
	if err := backfillTableNormalizedHosts(
		`SELECT id, IFNULL(host, '') FROM endpoints WHERE norm_host IS NULL AND id > ? ORDER BY id LIMIT ?`,
		`UPDATE endpoints SET norm_host = ? WHERE id = ?`,
	); err != nil {
		return err
	}
	return backfillTableNormalizedHosts(
		`SELECT id, host FROM vulnerabilities WHERE norm_host IS NULL AND id > ? ORDER BY id LIMIT ?`,
		`UPDATE vulnerabilities SET norm_host = ? WHERE id = ?`,
	)
}

type idHost struct {
	id   int64
	host string
}

func backfillTableNormalizedHosts(selectSQL, updateSQL string) error {
	const chunkSize = 2000
	var lastID int64
	for {
		rows, err := DB.Query(selectSQL, lastID, chunkSize)
		if err != nil {
			return err
		}
		var batch []idHost
		for rows.Next() {
			var ih idHost
			if err := rows.Scan(&ih.id, &ih.host); err != nil {
				_ = rows.Close()
				return err
			}
			batch = append(batch, ih)
			lastID = ih.id
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()

		if len(batch) == 0 {
			break
		}
		if err := applyNormHostBatch(batch, updateSQL); err != nil {
			return err
		}
		if len(batch) < chunkSize {
			break
		}
	}
	return nil
}

func applyNormHostBatch(batch []idHost, updateSQL string) error {
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.Prepare(updateSQL)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, ih := range batch {
		if _, err := stmt.Exec(NormalizeHostKey(ih.host), ih.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Close closes the database connection
func Close() error {
	bumpDataVersion()
	if DB != nil {
		return DB.Close()
	}
	return nil
}

// GetDefaultDBPath returns the default database path
func GetDefaultDBPath() string {
	return paths.DatabasePath()
}

// VacuumDatabase runs VACUUM to reclaim space after deletions
func VacuumDatabase() error {
	if DB == nil {
		return ErrDBNotInitialized
	}
	_, err := DB.Exec("VACUUM")
	return err
}

// --- Aggregate Count Functions (for status dashboard) ---

func getCount(query string) (int, error) {
	if DB == nil {
		return 0, ErrDBNotInitialized
	}
	var count int
	err := DB.QueryRow(query).Scan(&count)
	if err != nil {
		return 0, err
	}
	return count, nil
}
