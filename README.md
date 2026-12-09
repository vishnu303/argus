# Argus

[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=for-the-badge&logo=go)](https://golang.org)
[![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?style=for-the-badge&logo=sqlite)](https://sqlite.org)
[![Platform](https://img.shields.io/badge/Platform-Linux-FCC624?style=for-the-badge&logo=linux)](https://linux.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

> **Argus** is an enterprise-grade, single-binary Go pentesting orchestration framework built for professional bug hunters and red teams. It automates high-performance multi-phase reconnaissance, stores results in a centralized SQLite database, tracks targets over time with stateful diffs, and fires real-time alerts on critical discoveries.

---

## ⚡ Core Capabilities

*   **Stateful 21-Step Wildcard Recon**: End-to-end domain discovery, HTTP probing, historical URL extraction, vulnerability auditing, and WAF fingerprinting.
*   **Stateful 3-Step Company Discovery**: Network ASN mappings, reverse-WHOIS root enumeration, and public cloud asset discovery.
*   **Relational Intelligence**: Stores all assets, open ports, vulnerabilities, URLs, and API endpoints in a high-speed local SQLite database.
*   **Intelligent ROI Ranking**: Evaluates crawled endpoints to rank test targets by vulnerability density and potential ROI.
*   **Continuous Monitoring & Diffs**: Compare scans over time to immediately isolate new subdomains, ports, or vulnerabilities.
*   **Real-time Alerts**: Native webhook support for Discord, Slack, Telegram, and generic HTTP endpoints with automated subdomain takeover detection.

---

## 🎮 Consolidated Command Center

All commands in the Argus ecosystem—including installation, building, testing, scanning, querying, diffing, reporting, configuration, and scheduling—are consolidated in this single section. There are no scattered commands throughout the rest of the document.

### 1. Build & Installation (Makefile)

Run these targets from the root of the cloned repository directory to compile the binary and provision external engines.

```bash
# Clone the repository
git clone https://github.com/vishnu303/argus.git && cd argus

# Orchestration targets
make all            # Installs argus binary and provisions all 25 tools (Recommended)
make build          # Compiles the single argus binary in the local directory
make install        # Installs the compiled binary globally to /usr/local/bin
make setup          # Provisions and compiles all 25 third-party tools
make test           # Executes the Go unit test suite
make vet            # Performs static analysis and code verification
make clean          # Cleans up local compilation and build artifacts
```

### 2. Reconnaissance & Scanning

| Purpose | Command |
| :--- | :--- |
| **Standard Scan** | `argus wildcard -d target.com` |
| **Fast Scan** *(Skip heavy DNS/vuln/port scans)* | `argus wildcard -d target.com --skip-amass --skip-naabu --skip-nuclei` |
| **Stealth Scan** *(Proxy + Rate limit)* | `argus wildcard -d target.com --proxy socks5://127.0.0.1:9050 --rate-limit 10` |
| **Auto-Proxy Scan** *(Free rotating proxies)* | `argus wildcard -d target.com --auto-proxy` |
| **Auto-Proxy + Stealth** | `argus wildcard -d target.com --auto-proxy --rate-limit 10` |
| **Stateful Resume** | `argus wildcard -d target.com --resume <scan_id>` |
| **Session-Authenticated Scan** | `argus wildcard -d target.com --cookie "PHPSESSID=abc; auth=1" -H "X-Client: Pro" --token "jwt_value"` |
| **Execution Logging** | `argus wildcard -d target.com --log` |
| **Company Discovery** | `argus company -n "Acme Corporation"` |
| **Company Discovery + Auto Wildcard** | `argus company -n "Acme Corporation" --wildcard` |
| **Company Discovery** *(Fast)* | `argus company -n "Acme Corporation" --skip-metabigor` |
| **Company Discovery** *(With Logging)* | `argus company -n "Acme Corporation" --log` |


### 3. Database Queries & Filtering

Extract, pivot, and visually explore relational reconnaissance datasets directly from the local SQLite database.

```bash
# Interactive TUI Query Explorer
argus query                              # Launch the Unified Query & Findings TUI Console
argus query 12 --page-size 200           # Open Scan #12 with 200 rows per page

# Subdomain & Network Queries (omit [scan_id] to use latest scan)
argus query subdomains --live            # Filter for live HTTP assets only
argus query subdomains --grep api --raw  # Output matching raw domains one per line
argus query subdomains 1 --json -o subs.json # Stream results cleanly as JSON
argus query ports --live --limit 50      # List first 50 open ports on live hosts

# Vulnerabilities, URLs, & Endpoints
argus query vulns --live --severity high # Filter live-host high-severity findings
argus query urls --grep /api --offset 20 # Skip first 20 matching crawled URLs
argus query urls --raw -o urls_for_burp.txt # Stream all raw URLs to file (O(1) RAM)
argus query endpoints --live --grep auth # List API endpoints on live hosts matching 'auth'

# Attack Surface Analysis
argus query roi --limit 10               # Rank top 10 targets (use --limit 0 for all)
argus query roi 1 --json -o roi.json     # Stream ROI targets directly to JSON
argus diff 1 2                           # Isolate differences (new subdomains, open ports, vulns) between two scans
```

### 4. Telemetry & Environment Control

Manage running scans, configure system options, clean up old records, and verify tool health.

```bash
# Dashboard & Telemetry
argus status                             # Show interactive dashboard of active and historical runs
argus scans list                         # List database scan history and run metadata
argus scans show <id>                    # Inspect detailed runtime metrics for a specific scan
argus scans resume <id>                  # Resume a suspended or interrupted scan from the database
argus scans delete <id>                  # Delete metadata and tables for a single scan ID

# Data Cleanups
argus delete target target.com           # Completely purge all database entries for a target domain
argus delete old 30                      # Delete all database runs and assets older than 30 days
argus delete list                        # Catalog and list all scans flagged as eligible for deletion

# Tooling Checks & Provisioning
argus setup                              # Install missing external third-party dependencies
argus setup --update                     # Update outdated tools, Nuclei templates, and wordlists (version-checked; never downgrades x8 on a failed lookup, and reuses an existing system SecLists copy instead of re-downloading)
argus setup --update --force             # Force rebuild/reinstall all dependencies regardless of version
argus setup --update --tool nuclei,x8    # Update only specific tools or sections (go, python, x8, massdns, seclists, templates)
argus setup --update --skip-seclists     # Update tools while skipping SecLists check/download
argus tools list                         # Show categorization list of all 25 integrated engines
argus tools check                        # Perform disk audits and check binary paths for all tools
```

### 5. Config Management

```bash
argus config path                        # Display filepath to local config.yaml
argus config show                        # Print compiled configuration schema currently loaded
argus config edit                        # Open config.yaml in the system default CLI text editor
argus config set api_keys.github ghp_xx  # Programmatically write GitHub token for subdomains
argus config set notifications.enabled true # Programmatically enable notification dispatchers
# Passive search-engine providers for `uncover` (Step 5). FOFA / Quake /
# ZoomEye use email-style two-factor auth — set both the key and the email
# half, otherwise the engine is silently dropped from the search:
argus config set api_keys.shodan <key>            # Shodan (key only)
argus config set api_keys.censys_id <id>          # Censys — id + secret pair
argus config set api_keys.censys_secret <secret>
argus config set api_keys.fofa <key>              # FOFA — key + email pair
argus config set api_keys.fofa_email <email>
argus config set api_keys.quake <key>             # Quake (360) — key + email pair
argus config set api_keys.quake_email <email>
argus config set api_keys.zoomeye <key>           # ZoomEye — key + email pair
argus config set api_keys.zoomeye_email <email>
argus config reset                       # Overwrite config.yaml back to system defaults
```

### 6. Reports & Text File Exports

```bash
argus report generate 1 --format html    # Output an interactive HTML/Markdown report of scan assets
argus export 1                           # Dump raw text asset files from database to the workspace directory
```

### 7. Continuous Automation (System Cron)

Integrate these system scheduler triggers directly into your crontab environment for continuous surveillance.

```bash
# Quiet, bandwidth-controlled daily scan at midnight
0 0 * * * /usr/local/bin/argus wildcard -d target.com --rate-limit 5

# Compare latest scan states automatically every Sunday
argus diff <previous_id> <latest_id>

# Run a weekly database prune to clean out data older than 7 days
0 0 * * 0 /usr/local/bin/argus delete old 7
```

---

## 📦 System Provisioning & Requirements

Argus is packaged as a single static binary. It acts as an orchestration engine, launching and managing 25 third-party security utilities.

> [!IMPORTANT]  
> **Host Requirements:** Linux operating system (tested extensively on Ubuntu, Arch, and CachyOS) on AMD64, ARM64, or 386 architectures. Git must be pre-installed.
> Go 1.26 or greater is required; if missing or outdated, the setup script automatically installs and configures it under `~/.local/go` (requiring no sudo or root privileges).
> All external scanning engines (such as Amass, Nuclei, Httpx, Dalfox) are dynamically compiled and verified during the `make all` bootstrap process (syntax detailed in the Command Center).

---

## 🌪️ Reconnaissance Pipelines

Argus orchestrates complex multi-stage recon chains, consolidating raw outputs into optimized files and structured SQLite database schemas.

### A. Wildcard Workflow (21 Steps)
```
[Proxy Scraping] ──> [Asset Discovery] ──> [DNS & Port Validation] ──> [Content crawling] ──> [Vulnerability Audits] ──> [WAF Fingerprints]
```

| Phase | Steps | Key Tools Used | Central Artifact Generated (in `final_files/`) |
| :--- | :--- | :--- | :--- |
| **Phase 0: Proxy Scraping** | 1 | `mubeng`, `proxy-scraper-checker` | `proxy_pool.txt` + rotating proxy server |
| **Phase 1: Asset Discovery** | 2–5 | `subfinder`, `assetfinder`, `sublist3r`, `amass`, `uncover`, `github-subdomains` | `final_subdomains.txt` |
| **Phase 2: Validation** | 6–10 | `dnsx`, `shuffledns`, `naabu`, `httpx`, `tlsx` | `live_subdomains.txt`, `open_ports.txt` |
| **Phase 3: Content Discovery** | 11–16 | `waybackurls`, `gau`, `katana`, `gospider`, `ffuf`, `jsluice`, `x8`, `httpx` | `all_urls.txt`, `urls_200.txt`, `gf_secrets_findings.txt` |
| **Phase 4: Vulnerability Scan** | 17–20 | `nuclei` (takeovers, infra CVE, DAST), `dalfox` | `nuclei_vulns.json`, `nuclei_misconfig.json`, `nuclei_dast.json`, `dalfox_xss.jsonl`, `vulnerabilities.txt`, `vulnerabilities_critical_high.txt` |
| **Phase 5: Fingerprinting** | 21 | `httpx`, `nuclei` | `httpx_tech.json`, `nuclei_waf.json` |

<details>
<summary>🔍 Expand Detailed 21-Step Pipeline Spec</summary>

| Step | Engine | Purpose / Action | Skip Trigger Flag |
| :--- | :--- | :--- | :--- |
| 1 | `mubeng` | Auto-scrape free proxies, validate against target, start rotating proxy (auto-revalidates/refreshes stale pools mid-scan) | `--auto-proxy` to enable |
| 2 | `subfinder`, `assetfinder`, `sublist3r` | Passive domain enumeration | - |
| 3 | `amass` | High-depth active DNS brute-forcing | `--skip-amass` |
| 4 | `github-subdomains` | Scraping Github public repos for references | Needs `--github-token` |
| 5 | `uncover` | Passive search engine dorking (`domain` + `ssl:` queries, URL extraction) | `--skip-uncover` |
| 6 | `dnsx` | Subdomain DNS resolution, IP persistence, record mining, and bounded permutations | - |
| 7 | `shuffledns` | Active DNS wild-card brute-forcing, subzone expansion, and resolution | `--skip-shuffledns` |
| 8 | `naabu` | Multi-port scanning on resolved IPs + Uncover IPs/ports (mapped back to hosts) | `--skip-naabu` |
| 9 | `httpx` | Live web probing (`-efqdn`, chains, header subdomain harvest) + passive WAF/tech | - |
| 10 | `tlsx` | SSL/TLS cert analysis (`subject_cn` + SAN mining/re-probe) & metadata enrichment | `--skip-tlsx` |
| 11 | `waybackurls`, `gau` | Historical archive URL discovery (retry-safe streaming + subdomain harvest) | - |
| 12 | `katana`, `gospider` | Dynamic web spiders with Katana form/XHR JSONL extraction & sitemap crawl | `--skip-crawl` |
| 13 | `ffuf` | Multi-host path, discovered-dir, & targeted-extension fuzzing with ROI ranking | Needs `--wordlist` |
| 14 | `jsluice` | JS Deep Analysis (`jsluice` AST/secrets + regex + inline/external source maps + re-probe) | `--skip-js` |
| 15 | `x8` | Query + POST body parameter discovery on ROI-ranked dynamic/form/XHR endpoints | `--skip-x8` |
| 16 | `httpx` | Live URL validation (`urlSignatureKey` dedup, open-redirect capture, ROI scoring) | - |
| 17 | `nuclei` | Subdomain takeover detection (HTTP fingerprint & dangling NXDOMAIN CNAME verified) | `--skip-takeovers` |
| 18 | `nuclei` | Multi-pass infra scanning (smart-CVE, misconfig, exposure, paths, network ports) | `--skip-nuclei` |
| 19 | `nuclei` | Dynamic application testing (DAST) across live, x8, and open-redirect URLs | `--skip-nuclei` |
| 20 | `dalfox` | Rate-aligned `--context-aware` XSS scanning (+ optional blind XSS callback) | `--skip-dalfox` |
| 21 | `httpx`, `nuclei` | Technology classification (reusing & persisting fingerprints) + active WAF ID | `--skip-fingerprint` |

</details>

### B. Company Discovery Workflow (3 Steps)
Automates target profiling and corporate footprinting before launching active domain tests.

| Step | Utility | Scope of Action | Skip Trigger Flag |
| :--- | :--- | :--- | :--- |
| **1** | `metabigor` | Discovers network ranges, ASN prefixes, and routing tables | `--skip-metabigor` |
| **2** | `amass intel` | Performs reverse WHOIS lookups to discover root domain registrations | `--skip-amass-intel` |
| **3** | `cloud_enum` | Audits public cloud storage infrastructure (AWS, GCP, Azure) | `--skip-cloud-enum` |

---

## 🛡️ Enterprise Stealth & WAF Bypass Playbook

Argus is designed to traverse hostile, firewalled networks. It includes granular controls for request personalization, proxy routing, and firewall evasion. Detailed CLI flag invocations are cataloged inside the **Consolidated Command Center** under *Reconnaissance & Scanning*.

### 🔑 Authenticated State Auditing
Allows you to audit deeply nested authenticated application zones (private APIs, parameterized endpoints, gated directories). You can feed complex session cookies (`--cookie`), customized request headers (`-H`), and shorthand OAuth authorization tokens (`--token`) directly into Argus. The engine transparently parses these structures and cascades them down to sub-executables like `httpx`, `katana`, `nuclei`, and `dalfox`.

### 🕴️ Complete Anonymization & Routing
- **User-Agent Rotation:** Enabled natively by default (`ua_rotation: true` in config). Argus dynamically swaps standard command-line user-agent headers for authentic, rotating desktop and mobile browser signatures (Chrome, Firefox, Safari) on every request, evading signature-based blocking.
- **Proxy Cascading:** Pipe all underlying scanning traffic through an external gateway. Pass SOCKS5 (e.g., Tor) or HTTP (e.g., Burp Suite) configurations to route execution, audit logs, or debugging sessions.
- **Automated Proxy Rotation (`--auto-proxy`):** Scrapes and validates free proxies at Step 1, starts `mubeng` as a local rotating proxy server, and automatically monitors/revalidates stale proxy pools across long scans. Every outgoing request from every tool uses a different exit IP address — no manual proxy configuration needed.

### 🎯 Target Scope & Domain Filtering

Argus supports precise filtering of target domains, IPs, and ports to restrict scanning activities. The scope configuration is defined in the `config.yaml` file under the `scope` block:
- **Default Domain Containment**: When no `in_scope` patterns are defined for a domain scan, Argus still restricts discovered hosts and URLs to `<domain>` and `*.<domain>`, ensuring third-party domains cannot slip into scope. Configured `out_of_scope` patterns and `exclude_ips` CIDR/IP exclusions always apply.
- **Default Regex Anchoring**: When scope patterns (in-scope or out-of-scope) are configured, the engine automatically anchors the patterns as `^(?:PATTERN)$` (unless they already start with `^` or end with `$`) to prevent substring-bypass injection and ungrouped alternation leaks (e.g., `foo.com|bar.com` becomes `^(?:foo.com|bar.com)$`, and `example.com` will not match `evil-example.com` or `example.com.attacker.io`).
- **IP Target Behavior**: When `in_scope` patterns are active, scanning bare-IP targets (targets where the domain is empty) is blocked unless explicitly permitted by `in_scope` and not excluded by `exclude_ips`.

---

## ⚖️ Legal & Disclaimer

**Disclaimer:** This utility is designed strictly for authorized penetration testing, vulnerability assessment, and approved bug bounty participation. The author assumes absolutely zero liability for unauthorized exploitation, service degradation, or system misuse. Ensure explicit written consent is secured before directing high-volume testing assets at external target nodes.

**License:** MIT License. Developed by [vishnu303](https://github.com/vishnu303).
