package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/paths"
)

// Config represents the main configuration structure
type Config struct {
	// General settings
	General GeneralConfig `yaml:"general"`

	// API Keys for various services
	APIKeys APIKeysConfig `yaml:"api_keys"`

	// Tool-specific configurations
	Tools ToolsConfig `yaml:"tools"`

	// Notification settings
	Notifications NotificationConfig `yaml:"notifications"`

	// Scope settings
	Scope ScopeConfig `yaml:"scope"`

	// Rate limiting
	RateLimits RateLimitConfig `yaml:"rate_limits"`
}

// JSAnalysisConfig controls the unified JavaScript Deep Analysis step.
type JSAnalysisConfig struct {
	JSLimit        int  `yaml:"js_limit"`          // max JS URLs to fetch & analyze (default: 5000)
	Threads        int  `yaml:"js_threads"`        // concurrent fetch workers (default: 15)
	MaxFileMB      int  `yaml:"js_max_file_mb"`    // max size per JS file in MB (default: 15)
	MapMaxMB       int  `yaml:"js_map_max_mb"`     // max size per source map in MB (default: 20)
	ValidateLimit  int  `yaml:"js_validate_limit"` // max secrets to live-validate per scan (default: 50)
	MaxTimeout     int  `yaml:"max_timeout_min"`   // entire JS analysis step timeout in minutes (default: 120)
	SkipValidation bool `yaml:"skip_validation"`   // disable live secret validation checks
}

type GeneralConfig struct {
	// Default execution mode: native or docker
	Mode string `yaml:"mode"`

	// Enable verbose logging
	Verbose bool `yaml:"verbose"`

	// Retry configuration
	MaxRetries    int `yaml:"max_retries"`     // number of retries for failed tools (default: 1)
	RetryDelaySec int `yaml:"retry_delay_sec"` // seconds between retries (default: 3)

	// WAF evasion: User-Agent rotation
	UARotation bool   `yaml:"ua_rotation"` // true = rotate real browser UAs on target-facing tools
	UserAgent  string `yaml:"user_agent"`  // override: use this fixed UA instead of rotation

	// WAF evasion: Proxy support
	Proxy string `yaml:"proxy"` // e.g., "socks5://127.0.0.1:9050" or "http://proxy:8080"

	// DNS resolvers file path
	ResolversFile string `yaml:"resolvers_file"`

	// Output directory for scan results
	OutputDir string `yaml:"output_dir"`

	// Database path
	DatabasePath string `yaml:"database_path"`

	// Wordlist paths
	Wordlists WordlistsConfig `yaml:"wordlists"`

	// Deprecated: use js_analysis.js_limit instead. Kept for backward compat;
	// if js_analysis block is absent and this is non-zero, it overrides js_analysis.js_limit.
	JSLimit int `yaml:"js_limit"`

	// JavaScript Deep Analysis configuration
	JSAnalysis JSAnalysisConfig `yaml:"js_analysis"`

	// Automated proxy scraping and rotation
	ProxyScraping ProxyScrapingConfig `yaml:"proxy_scraping"`
}

type WordlistsConfig struct {
	// Subdomain wordlist for brute forcing
	Subdomains string `yaml:"subdomains"`

	// Directory fuzzing wordlist
	Directories string `yaml:"directories"`

	// Common parameters wordlist
	Parameters string `yaml:"parameters"`
}

type APIKeysConfig struct {
	// GitHub token for github-subdomains and github-endpoints
	GitHub string `yaml:"github"`

	// Shodan API key
	Shodan string `yaml:"shodan"`

	// Censys API credentials (used by uncover; set censys_id+censys_secret in env or config)
	CensysID     string `yaml:"censys_id"`
	CensysSecret string `yaml:"censys_secret"`
	// Censys is a combined shorthand: set to "id:secret" for uncover -e censys support
	Censys string `yaml:"censys"`

	// Fofa API key (FOFA classic two-factor auth)
	Fofa      string `yaml:"fofa"`
	FofaEmail string `yaml:"fofa_email"`

	// Quake (360) API credentials — email + key pair for uncover -e quake
	Quake      string `yaml:"quake"`
	QuakeEmail string `yaml:"quake_email"`

	// ZoomEye API credentials — email + key pair for uncover -e zoomeye
	ZoomEye      string `yaml:"zoomeye"`
	ZoomEyeEmail string `yaml:"zoomeye_email"`

	// SecurityTrails API key
	SecurityTrails string `yaml:"securitytrails"`

	// VirusTotal API key (also passed to subfinder as provider key)
	VirusTotal string `yaml:"virustotal"`

	// Chaos API key (ProjectDiscovery; also passed to subfinder as provider key)
	Chaos string `yaml:"chaos"`
}

type ToolsConfig struct {
	// Subfinder specific settings
	Subfinder SubfinderConfig `yaml:"subfinder"`

	// Assetfinder specific settings
	Assetfinder AssetfinderConfig `yaml:"assetfinder"`

	// Amass specific settings
	Amass AmassConfig `yaml:"amass"`

	// Nuclei specific settings
	Nuclei NucleiConfig `yaml:"nuclei"`

	// Httpx specific settings
	Httpx HttpxConfig `yaml:"httpx"`

	// Naabu specific settings
	Naabu NaabuConfig `yaml:"naabu"`

	// Ffuf specific settings
	Ffuf FfufConfig `yaml:"ffuf"`

	// Dalfox specific settings
	Dalfox DalfoxConfig `yaml:"dalfox"`

	// Katana specific settings
	Katana KatanaConfig `yaml:"katana"`

	// GoSpider specific settings
	GoSpider GoSpiderConfig `yaml:"gospider"`

	// Uncover specific settings
	Uncover UncoverConfig `yaml:"uncover"`

	// Tlsx specific settings
	Tlsx TlsxConfig `yaml:"tlsx"`

	// ShuffleDNS specific settings
	ShuffleDNS ShuffleDNSConfig `yaml:"shuffledns"`

	// DNSx specific settings
	DNSx DNSxConfig `yaml:"dnsx"`

	// X8 specific settings
	X8 X8Config `yaml:"x8"`

	// Sublist3r specific settings
	Sublist3r Sublist3rConfig `yaml:"sublist3r"`

	// GAU specific settings
	GAU GAUConfig `yaml:"gau"`

	// Waybackurls specific settings
	Waybackurls WaybackurlsConfig `yaml:"waybackurls"`
}

type SubfinderConfig struct {
	Threads    int `yaml:"threads"`         // concurrent threads for passive enumeration (default: 30)
	Timeout    int `yaml:"timeout"`         // timeout in seconds per source (default: 30)
	MaxTimeout int `yaml:"max_timeout_min"` // hard process timeout in minutes (default: 15)
}

type AssetfinderConfig struct {
	Timeout int `yaml:"timeout"` // max runtime in seconds (default: 60)
}

type AmassConfig struct {
	Timeout int `yaml:"timeout"` // max runtime in minutes for Amass (default: 60)
}

type NucleiConfig struct {
	Concurrency    int      `yaml:"concurrency"`      // concurrent template executions (default: 25)
	RateLimit      int      `yaml:"rate_limit"`       // max requests per second (default: 150)
	ExcludeTags    []string `yaml:"exclude_tags"`     // template tags to exclude (default: [dos, fuzz])
	Severity       []string `yaml:"severity"`         // severities to scan (default: [low, medium, high, critical])
	DisableOOB     *bool    `yaml:"disable_oob"`      // disable Interactsh OOB checks — prevents hangs (default: true)
	MaxHostError   int      `yaml:"max_host_error"`   // max errors per host before Nuclei skips it (default: 10)
	MaxTimeout     int      `yaml:"max_timeout_min"`  // hard process timeout per Nuclei run in minutes (default: 180)
	DASTMaxTimeout int      `yaml:"dast_timeout_min"` // DAST scan timeout in minutes (default: 240)
	DASTMaxURLs    int      `yaml:"dast_max_urls"`    // cap parameterized/form URLs passed to DAST (default: 5000)
	PathScanLimit  int      `yaml:"path_scan_limit"`  // cap discovered high-signal paths scanned for exposures/configs (default: 200)
	WAFMaxTimeout  int      `yaml:"waf_timeout_min"`  // WAF detection timeout in minutes (default: 10)
	DASTAggression string   `yaml:"dast_aggression"`  // DAST fuzzing payload count: low/medium/high (default: high)
}

type DalfoxConfig struct {
	Concurrency    int    `yaml:"concurrency"`      // concurrent worker threads for XSS fuzzing (default: 20)
	MaxURLs        int    `yaml:"max_urls"`         // cap parameterized URLs (default: 500)
	SkipThirdParty *bool  `yaml:"skip_third_party"` // filter non-target domains (default: true)
	BlindXSSURL    string `yaml:"blind_xss_url"`    // optional blind XSS callback URL (-b)
	MaxTimeout     int    `yaml:"max_timeout_min"`  // hard process timeout per run in minutes (default: 120)
}

type HttpxConfig struct {
	Threads            int      `yaml:"threads"`                 // concurrent probing threads (default: 50)
	Timeout            int      `yaml:"timeout"`                 // per-request timeout in seconds (default: 10)
	Ports              []string `yaml:"ports"`                   // ports to probe (default: [80, 443, 8080, 8443, 8000, 8888])
	FollowRedirects    bool     `yaml:"follow_redirects"`        // follow HTTP redirects (default: true)
	FingerprintTimeout int      `yaml:"fingerprint_timeout_min"` // fingerprint step timeout in minutes (default: 10)
}

type NaabuConfig struct {
	Threads int    `yaml:"threads"` // concurrent scanning threads (default: 25)
	Rate    int    `yaml:"rate"`    // packets per second (default: 1000)
	Ports   string `yaml:"ports"`   // port spec: "top-1000", "80,443,8080", or range (default: top-1000)
	// Timeout represents the maximum runtime in minutes for Naabu.
	// For backwards compatibility, it is kept as "Timeout" rather than "MaxTimeout".
	Timeout int `yaml:"timeout"` // max runtime in minutes for Naabu (default: 240)
}

type FfufConfig struct {
	Threads         int      `yaml:"threads"`          // concurrent fuzzing threads per host (default: 50)
	HostConcurrency int      `yaml:"host_concurrency"` // concurrent hosts to fuzz in parallel (default: 4)
	Timeout         int      `yaml:"timeout"`          // per-request timeout in seconds (default: 10)
	MatchCodes      []int    `yaml:"match_codes"`      // HTTP status codes to report as findings (default: 200,201,204,301,...)
	MaxHosts        int      `yaml:"max_hosts"`        // cap live hosts to fuzz per scan (default: 1000)
	BaseDirCap      int      `yaml:"base_dir_cap"`     // max discovered parent directories per host to fuzz beyond root (default: 3)
	Extensions      []string `yaml:"extensions"`       // optional high-signal extensions to append on top hosts (default: [.bak,.old,.json,.sql,.env])
	MaxTimeout      int      `yaml:"max_timeout_min"`  // hard process timeout per ffuf run in minutes (default: 180)
}

type KatanaConfig struct {
	// Timeout represents the maximum runtime in minutes for Katana.
	// For backwards compatibility, it is kept as "Timeout" rather than "MaxTimeout".
	Timeout int `yaml:"timeout"` // max runtime in minutes for Katana (default: 300)
}

type GoSpiderConfig struct {
	// Timeout represents the maximum runtime in minutes for GoSpider.
	// For backwards compatibility, it is kept as "Timeout" rather than "MaxTimeout".
	Timeout int `yaml:"timeout"` // max runtime in minutes for GoSpider (default: 300)
}

type UncoverConfig struct {
	Timeout int `yaml:"timeout"` // max runtime in seconds (default: 120)
	Limit   int `yaml:"limit"`   // max results per query (default: 1000)
}

type TlsxConfig struct {
	MaxTimeout int `yaml:"max_timeout_min"` // hard process timeout in minutes (default: 30)
}

type ShuffleDNSConfig struct {
	MaxTimeout int `yaml:"max_timeout_min"` // hard process timeout in minutes (default: 60)
}

type DNSxConfig struct {
	MaxTimeout int `yaml:"max_timeout_min"` // hard process timeout in minutes (default: 60)
}

type X8Config struct {
	MaxTimeout    int   `yaml:"max_timeout_min"` // hard process timeout in minutes (default: 120)
	MaxTargets    int   `yaml:"max_targets"`     // max live target URLs for parameter discovery (default: 150)
	BodyDiscovery *bool `yaml:"body_discovery"`  // also probe top endpoints with POST body parameters (default: true)
}

type Sublist3rConfig struct {
	MaxTimeout int `yaml:"max_timeout_min"` // hard process timeout in minutes (default: 15)
}

type GAUConfig struct {
	MaxTimeout int `yaml:"max_timeout_min"` // hard process timeout in minutes (default: 30)
}

type WaybackurlsConfig struct {
	MaxTimeout int `yaml:"max_timeout_min"` // hard process timeout in minutes (default: 20)
}

type NotificationConfig struct {
	// Enable notifications
	Enabled bool `yaml:"enabled"`

	// Send a notification when each scan step completes
	StepComplete bool `yaml:"step_complete"`

	// Minimum severity to notify: info, low, medium, high, critical
	MinSeverity string `yaml:"min_severity"`

	// Discord webhook URL
	DiscordWebhook string `yaml:"discord_webhook"`

	// Slack webhook URL
	SlackWebhook string `yaml:"slack_webhook"`

	// Telegram bot settings
	TelegramBotToken string `yaml:"telegram_bot_token"`
	TelegramChatID   string `yaml:"telegram_chat_id"`

	// Generic webhook URL
	WebhookURL string `yaml:"webhook_url"`
}

type ScopeConfig struct {
	// In-scope domains/patterns (regex supported)
	InScope []string `yaml:"in_scope"`

	// Out-of-scope domains/patterns (regex supported)
	OutOfScope []string `yaml:"out_of_scope"`

	// Exclude IPs/CIDRs
	ExcludeIPs []string `yaml:"exclude_ips"`

	// Only scan specific ports
	AllowedPorts []int `yaml:"allowed_ports"`
}

type RateLimitConfig struct {
	// Global requests per second limit — acts as a ceiling across all tools.
	// Per-tool rates are configured in their respective tools.* sections.
	GlobalRPS int `yaml:"global_rps"`
}

// ProxyScrapingConfig controls the automated proxy scraping and rotation step.
type ProxyScrapingConfig struct {
	// Max runtime for proxy scraping in minutes (default: 10).
	// Covers both scraping from public sources and checking against the target domain.
	TimeoutMin int `yaml:"timeout_min"`

	// Number of proxies to check simultaneously (default: 256)
	MaxConcurrent int `yaml:"max_concurrent"`

	// Preferred proxy protocol order (default: ["socks5","http","socks4"])
	ProxyTypes []string `yaml:"proxy_types"`

	// Mubeng rotation method: "random" or "sequent" (default: "random")
	RotateMethod string `yaml:"rotate_method"`

	// Rotate proxy after every N requests (default: 1 = every request)
	RotateEvery int `yaml:"rotate_every"`

	// Re-validate/refresh scraped proxy pool after this many minutes (default: 30; 0 disables)
	RefreshIntervalMin int `yaml:"refresh_interval_min"`
}

// expectedKeys maps each config path ("" for root, "general",
// "tools.nuclei", ...) to the set of valid YAML keys at that level. It is
// generated from the Config struct's yaml tags, so new fields are validated
// automatically and can never drift from the schema.
var expectedKeys = buildExpectedKeys(reflect.TypeOf(Config{}))

// buildExpectedKeys walks a config struct type via reflection and collects
// the valid yaml key names for every nesting level.
func buildExpectedKeys(t reflect.Type) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	var walk func(t reflect.Type, path string)
	walk = func(t reflect.Type, path string) {
		if t.Kind() == reflect.Ptr {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct {
			return
		}
		set, ok := out[path]
		if !ok {
			set = map[string]bool{}
			out[path] = set
		}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			tag := strings.Split(f.Tag.Get("yaml"), ",")[0]
			if tag == "" || tag == "-" {
				continue
			}
			set[tag] = true
			child := tag
			if path != "" {
				child = path + "." + tag
			}
			walk(f.Type, child)
		}
	}
	walk(t, "")
	return out
}

func validateYAMLNode(node *yaml.Node, path string) []string {
	var warnings []string
	if node.Kind == yaml.DocumentNode {
		for _, content := range node.Content {
			warnings = append(warnings, validateYAMLNode(content, path)...)
		}
		return warnings
	}

	if node.Kind != yaml.MappingNode {
		return warnings
	}

	expected, exists := expectedKeys[path]
	if !exists {
		return warnings
	}

	for i := 0; i < len(node.Content); i += 2 {
		keyNode := node.Content[i]
		valNode := node.Content[i+1]
		key := keyNode.Value

		displayPath := key
		if path != "" {
			displayPath = path + "." + key
		}
		if !expected[key] {
			warnings = append(warnings, fmt.Sprintf("unknown config key: %s", displayPath))
		} else {
			warnings = append(warnings, validateYAMLNode(valNode, displayPath)...)
		}
	}
	return warnings
}

// Load loads configuration from a YAML file. The Config is pre-seeded with
// DefaultConfig() before decoding, so any keys absent from the file keep
// their documented defaults — DefaultConfig is the single source of defaults.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	// First pass: validate YAML keys
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err == nil {
		warnings := validateYAMLNode(&root, "")
		for _, w := range warnings {
			logger.Warning("%s", w)
		}
	}

	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}

	resolveWordlists(cfg)
	migrateJSLimit(cfg)

	return cfg, nil
}

// LoadOrCreate loads config from path or creates a default one
func LoadOrCreate(path string) (*Config, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		// Create default config
		cfg := DefaultConfig()
		if err := Save(cfg, path); err != nil {
			return nil, fmt.Errorf("failed to create default config: %w", err)
		}
		return cfg, nil
	}

	return Load(path)
}

// Save saves configuration to a YAML file
func Save(cfg *Config, path string) error {
	// Ensure directory exists
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	header := `# Argus Configuration File
# Generated automatically - customize as needed
# Documentation: https://github.com/vishnu303/argus

`
	content := header + string(data)

	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}

	return nil
}

// Default tool tuning values used when seeding DefaultConfig. All timeouts
// are in seconds unless noted.
const (
	// DefaultThreads is the default concurrency for discovery tools.
	DefaultThreads = 30
	// DefaultHTTPTimeout caps long-running HTTP analysis steps (minutes scale).
	DefaultHTTPTimeout = 120
	// DefaultToolTimeout caps crawling/spidering tool runs.
	DefaultToolTimeout = 300
	// DefaultStepTimeout caps very long discovery steps (30 minutes).
	DefaultStepTimeout = 1800
	// DefaultMaxURLs caps URLs handed to a single fuzzing run.
	DefaultMaxURLs = 500
)

// DefaultConfig returns the default configuration
func DefaultConfig() *Config {
	argusDir := paths.ArgusHome()

	return &Config{
		General: GeneralConfig{
			OutputDir:     filepath.Join(argusDir, "scans"),
			DatabasePath:  filepath.Join(argusDir, "argus.db"),
			Mode:          "native",
			Verbose:       false,
			MaxRetries:    1,
			RetryDelaySec: 3,
			UARotation:    true,
			Wordlists: WordlistsConfig{
				Subdomains:  ResolveSecListFile("Discovery/DNS/subdomains-top1million-5000.txt"),
				Directories: ResolveSecListFile("Discovery/Web-Content/common.txt"),
				Parameters:  ResolveSecListFile("Discovery/Web-Content/burp-parameter-names.txt"),
			},
			JSLimit: 0, // deprecated; kept for backward compat
			JSAnalysis: JSAnalysisConfig{
				JSLimit:        5000,
				Threads:        15,
				MaxFileMB:      15,
				MapMaxMB:       20,
				ValidateLimit:  50,
				MaxTimeout:     DefaultHTTPTimeout, // 2 hours for entire JS analysis step
				SkipValidation: false,
			},
			ProxyScraping: ProxyScrapingConfig{
				TimeoutMin:         10,
				MaxConcurrent:      256,
				ProxyTypes:         []string{"socks5", "http", "socks4"},
				RotateMethod:       "random",
				RotateEvery:        1,
				RefreshIntervalMin: 30,
			},
		},
		// APIKeys starts empty; runtime resolution via GetAPIKey() handles env
		// vars dynamically without writing plaintext tokens to config.yaml.
		APIKeys: APIKeysConfig{},
		Tools: ToolsConfig{
			Subfinder: SubfinderConfig{
				Threads:    DefaultThreads,
				Timeout:    30,
				MaxTimeout: 15,
			},
			Assetfinder: AssetfinderConfig{
				Timeout: DefaultStepTimeout, // 30 minutes
			},
			Amass: AmassConfig{
				Timeout: 60,
			},
			Nuclei: NucleiConfig{
				Concurrency:    25,
				RateLimit:      150,
				Severity:       []string{"low", "medium", "high", "critical"},
				ExcludeTags:    []string{"dos", "fuzz"},
				DisableOOB:     newBool(true),
				MaxHostError:   10,
				MaxTimeout:     180,
				DASTMaxTimeout: 240, // 4 hours
				DASTMaxURLs:    5000,
				PathScanLimit:  200,
				WAFMaxTimeout:  10,
				DASTAggression: "high",
			},
			Httpx: HttpxConfig{
				Threads:            50,
				Timeout:            10,
				Ports:              []string{"80", "443", "8080", "8443", "8000", "8888", "3000", "9090", "4443", "5000"},
				FollowRedirects:    true,
				FingerprintTimeout: 10,
			},
			Naabu: NaabuConfig{
				Threads: 25,
				Rate:    1000,
				Timeout: 240,
			},
			Ffuf: FfufConfig{
				Threads:         50,
				HostConcurrency: 4,
				Timeout:         10,
				MatchCodes:      []int{200, 201, 204, 301, 302, 307, 401, 403, 405, 500},
				MaxHosts:        1000,
				BaseDirCap:      3,
				Extensions:      []string{".bak", ".old", ".json", ".sql", ".env"},
				MaxTimeout:      180,
			},
			Dalfox: DalfoxConfig{
				Concurrency:    20,
				MaxURLs:        DefaultMaxURLs,
				SkipThirdParty: newBool(true),
				MaxTimeout:     DefaultHTTPTimeout,
			},
			Katana: KatanaConfig{
				Timeout: DefaultToolTimeout,
			},
			GoSpider: GoSpiderConfig{
				Timeout: DefaultToolTimeout,
			},
			Uncover: UncoverConfig{
				Timeout: DefaultHTTPTimeout,
				Limit:   1000,
			},
			Tlsx: TlsxConfig{
				MaxTimeout: 30,
			},
			ShuffleDNS: ShuffleDNSConfig{
				MaxTimeout: 60,
			},
			DNSx: DNSxConfig{
				MaxTimeout: 60,
			},
			X8: X8Config{
				MaxTimeout:    DefaultHTTPTimeout,
				MaxTargets:    150,
				BodyDiscovery: newBool(true),
			},
			Sublist3r: Sublist3rConfig{
				MaxTimeout: 15,
			},
			GAU: GAUConfig{
				MaxTimeout: 30,
			},
			Waybackurls: WaybackurlsConfig{
				MaxTimeout: 20,
			},
		},
		Notifications: NotificationConfig{
			Enabled:      false,
			StepComplete: false,
			MinSeverity:  "high",
		},
		Scope: ScopeConfig{
			InScope:    []string{},
			OutOfScope: []string{},
			ExcludeIPs: []string{},
		},
		RateLimits: RateLimitConfig{
			GlobalRPS: 0, // disabled by default; set to cap all tools
		},
	}
}

// migrateJSLimit applies backward compatibility: if the deprecated top-level
// js_limit is set and the new js_analysis.js_limit is still at its default,
// the old value takes precedence so existing user configs keep working.
func migrateJSLimit(cfg *Config) {
	if cfg.General.JSLimit > 0 && cfg.General.JSAnalysis.JSLimit == 5000 {
		cfg.General.JSAnalysis.JSLimit = cfg.General.JSLimit
	}
}

func newBool(b bool) *bool {
	return &b
}

// resolveWordlists resolves default SecLists paths only when a wordlist field
// is left empty; explicitly configured paths are preserved and missing custom
// paths log a warning rather than silently falling back.
func resolveWordlists(cfg *Config) {
	resolve := func(label, configuredPath, subpath string) string {
		if configuredPath != "" {
			if _, err := os.Stat(configuredPath); err != nil {
				logger.Warning("Configured %s wordlist %q could not be accessed (%v)", label, configuredPath, err)
			}
			return configuredPath
		}
		if base := ResolveSecListsBase(); base != "" {
			resolved := filepath.Join(base, subpath)
			if _, err := os.Stat(resolved); err == nil {
				return resolved
			}
		}
		return ""
	}

	cfg.General.Wordlists.Subdomains = resolve("subdomains", cfg.General.Wordlists.Subdomains, filepath.Join("Discovery", "DNS", "subdomains-top1million-5000.txt"))
	cfg.General.Wordlists.Directories = resolve("directories", cfg.General.Wordlists.Directories, filepath.Join("Discovery", "Web-Content", "common.txt"))
	cfg.General.Wordlists.Parameters = resolve("parameters", cfg.General.Wordlists.Parameters, filepath.Join("Discovery", "Web-Content", "burp-parameter-names.txt"))
}

// GetDefaultConfigPath returns the default config file path
func GetDefaultConfigPath() string {
	return paths.ConfigPath()
}

// apiKeyEnvMap maps API key config names to their corresponding environment variable names.
var apiKeyEnvMap = map[string]string{
	"github":         "GITHUB_TOKEN",
	"shodan":         "SHODAN_API_KEY",
	"securitytrails": "SECURITYTRAILS_KEY",
	"virustotal":     "VT_API_KEY",
	"chaos":          "CHAOS_KEY",
	"censys_id":      "CENSYS_API_ID",
	"censys_secret":  "CENSYS_API_SECRET",
	"fofa":           "FOFA_KEY",
	"fofa_email":     "FOFA_EMAIL",
	"quake":          "QUAKE_KEY",
	"quake_email":    "QUAKE_EMAIL",
	"zoomeye":        "ZOOMEYE_KEY",
	"zoomeye_email":  "ZOOMEYE_EMAIL",
}

// ResolvedAPIKeys returns a copy of APIKeys with empty fields populated from
// environment variables (config values always win per field). Calling this instead
// of mutating c.APIKeys prevents env-var secrets from being written on Save().
func (c *Config) ResolvedAPIKeys() APIKeysConfig {
	if c == nil {
		return APIKeysConfig{}
	}
	resolved := c.APIKeys
	resolved.GitHub = c.lookupFieldOrEnv(resolved.GitHub, "github")
	resolved.Shodan = c.lookupFieldOrEnv(resolved.Shodan, "shodan")
	resolved.SecurityTrails = c.lookupFieldOrEnv(resolved.SecurityTrails, "securitytrails")
	resolved.VirusTotal = c.lookupFieldOrEnv(resolved.VirusTotal, "virustotal")
	resolved.Chaos = c.lookupFieldOrEnv(resolved.Chaos, "chaos")
	resolved.CensysID = c.lookupFieldOrEnv(resolved.CensysID, "censys_id")
	resolved.CensysSecret = c.lookupFieldOrEnv(resolved.CensysSecret, "censys_secret")
	resolved.Fofa = c.lookupFieldOrEnv(resolved.Fofa, "fofa")
	resolved.FofaEmail = c.lookupFieldOrEnv(resolved.FofaEmail, "fofa_email")
	resolved.Quake = c.lookupFieldOrEnv(resolved.Quake, "quake")
	resolved.QuakeEmail = c.lookupFieldOrEnv(resolved.QuakeEmail, "quake_email")
	resolved.ZoomEye = c.lookupFieldOrEnv(resolved.ZoomEye, "zoomeye")
	resolved.ZoomEyeEmail = c.lookupFieldOrEnv(resolved.ZoomEyeEmail, "zoomeye_email")
	return resolved
}

// GetAPIKey retrieves an API key from config or environment.
// Config values win over environment variables per field; paired providers
// (censys, fofa, quake, zoomeye) combine values resolved from either config or env.
//
// For the email-style API services (fofa, quake, zoomeye), the bare key name
// returns "<key>:<email>" when both halves are configured; callers that need
// the raw email alone may pass "<svc>_email". Censys requires both id and secret
// unless the combined "censys" shorthand is configured.
func (c *Config) GetAPIKey(name string) string {
	nameLower := strings.ToLower(name)
	switch nameLower {
	case "censys":
		if c.APIKeys.Censys != "" {
			return c.APIKeys.Censys
		}
		id := c.lookupFieldOrEnv(c.APIKeys.CensysID, "censys_id")
		secret := c.lookupFieldOrEnv(c.APIKeys.CensysSecret, "censys_secret")
		if id != "" && secret != "" {
			return id + ":" + secret
		}
		return ""
	case "fofa":
		return joinKeyEmail(
			c.lookupFieldOrEnv(c.APIKeys.Fofa, "fofa"),
			c.lookupFieldOrEnv(c.APIKeys.FofaEmail, "fofa_email"),
		)
	case "quake":
		return joinKeyEmail(
			c.lookupFieldOrEnv(c.APIKeys.Quake, "quake"),
			c.lookupFieldOrEnv(c.APIKeys.QuakeEmail, "quake_email"),
		)
	case "zoomeye":
		return joinKeyEmail(
			c.lookupFieldOrEnv(c.APIKeys.ZoomEye, "zoomeye"),
			c.lookupFieldOrEnv(c.APIKeys.ZoomEyeEmail, "zoomeye_email"),
		)
	}
	if val := c.lookupConfiguredKey(nameLower); val != "" {
		return val
	}
	if envVar, exists := apiKeyEnvMap[nameLower]; exists {
		return os.Getenv(envVar)
	}
	return ""
}

func (c *Config) lookupFieldOrEnv(cfgVal, envKey string) string {
	if cfgVal != "" {
		return cfgVal
	}
	if envVar, exists := apiKeyEnvMap[envKey]; exists {
		return os.Getenv(envVar)
	}
	return ""
}

// lookupConfiguredKey resolves a key from the config file only (no env
// fallback), applying the per-provider combination rules.
func (c *Config) lookupConfiguredKey(nameLower string) string {
	switch nameLower {
	case "github":
		return c.APIKeys.GitHub
	case "shodan":
		return c.APIKeys.Shodan
	case "securitytrails":
		return c.APIKeys.SecurityTrails
	case "virustotal":
		return c.APIKeys.VirusTotal
	case "chaos":
		return c.APIKeys.Chaos
	case "censys":
		return c.censysKey()
	case "censys_id":
		return c.APIKeys.CensysID
	case "censys_secret":
		return c.APIKeys.CensysSecret
	case "fofa":
		return joinKeyEmail(c.APIKeys.Fofa, c.APIKeys.FofaEmail)
	case "fofa_email":
		return c.APIKeys.FofaEmail
	case "quake":
		return joinKeyEmail(c.APIKeys.Quake, c.APIKeys.QuakeEmail)
	case "quake_email":
		return c.APIKeys.QuakeEmail
	case "zoomeye":
		return joinKeyEmail(c.APIKeys.ZoomEye, c.APIKeys.ZoomEyeEmail)
	case "zoomeye_email":
		return c.APIKeys.ZoomEyeEmail
	}
	return ""
}

// censysKey resolves the Censys credential: the combined shorthand wins;
// otherwise id:secret is assembled when both halves are configured.
func (c *Config) censysKey() string {
	if c.APIKeys.Censys != "" {
		return c.APIKeys.Censys
	}
	if c.APIKeys.CensysID != "" && c.APIKeys.CensysSecret != "" {
		return c.APIKeys.CensysID + ":" + c.APIKeys.CensysSecret
	}
	return ""
}

// joinKeyEmail returns "<key>:<email>" when both halves are configured,
// otherwise the bare key.
func joinKeyEmail(key, email string) string {
	if key != "" && email != "" {
		return key + ":" + email
	}
	return key
}

// ResolveSecListsBase returns the seclists installation base directory.
// It checks ~/.argus/seclists first, then ~/seclists, Arch Linux (/usr/share/seclists),
// and finally Debian/Kali (/usr/share/wordlists/seclists).
// Returns whichever path exists, or empty string if SecLists is not found.
func ResolveSecListsBase() string {
	var candidates []string
	if ah := paths.ArgusHome(); ah != "" {
		candidates = append(candidates,
			filepath.Join(ah, "seclists"),
			filepath.Join(ah, "SecLists"),
		)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, "seclists"),
			filepath.Join(home, "SecLists"),
		)
	}
	candidates = append(candidates,
		"/usr/share/seclists",
		"/usr/share/SecLists",
		"/usr/share/wordlists/seclists",
		"/usr/share/wordlists/SecLists",
	)

	for _, p := range candidates {
		if info, err := os.Stat(filepath.Join(p, "Discovery")); err == nil && info.IsDir() {
			return p
		}
	}
	return ""
}

// ResolveSecListFile checks if SecLists is installed on the host and returns the absolute path
// to the requested relative subpath (e.g. "Discovery/Web-Content/common.txt") if it exists.
// Returns empty string if SecLists is not found or the target file does not exist.
func ResolveSecListFile(subpath string) string {
	base := ResolveSecListsBase()
	if base == "" {
		return ""
	}
	target := filepath.Join(base, filepath.FromSlash(subpath))
	if info, err := os.Stat(target); err == nil && !info.IsDir() {
		return target
	}
	return ""
}
