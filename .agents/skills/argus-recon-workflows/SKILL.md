---
name: argus-recon-workflows
description: Use when modifying scan pipeline behavior — wildcard/company workflow steps, output files, scan progression, skip flags, resume, and interactions with reports, database, or notifications.
---

# Argus Recon Workflows

## When to use

Activate this skill when modifying or debugging the domain recon workflow steps, intermediate files, tool command arguments, or the data pipelines flowing through execution phases.

---

## 6-Phase Wildcard Workflow Topology (21 Steps)

The wildcard workflow runs in 6 logical phases. Steps communicate through files stored in `intermediate_files/` and save finalized data to SQLite and `final_files/`.

```
Phase 0: Proxy Scraping (Step 1)
   │
   ▼
Phase 1: Asset Discovery (Steps 2-5)   ──► Output: all_subdomains.txt
   │
   ▼
Phase 2: Validation (Steps 6-10)       ──► Output: live_hosts.txt
   │
   ▼
Phase 3: Content Discovery (Steps 11-16) ──► Output: all_urls_live.txt
   │
   ▼
Phase 4: Vulnerability Scan (Steps 17-20) ──► Persisted Findings
   │
   ▼
Phase 5: Fingerprinting (Step 21)      ──► Output: WAF/Tech JSON
```

---

## Workflow Steps Catalog

### Phase 0 — Proxy Scraping (`proxy_scraping.go`)
- **Step 1: `proxy_scraping`** (mubeng, proxy-scraper-checker):
  - Automatically triggered if `--auto-proxy` is set and `--proxy` is not.
  - Initializes the pool at Step 1 (and skips re-scraping on resume when no pending steps remain), keeps `AutoProxyActive` enabled for mid-scan retries if initial scraping fails, and preserves any existing `proxy_pool.txt` until replacement validation succeeds via atomic writes (`RevalidateOrRefreshPool` controlled by `general.proxy_scraping.refresh_interval_min`, default `30` minutes).
  - `proxy-scraper-checker` scrapes 100+ public proxy feeds and validates each against `https://<target-domain>` (10-minute default timeout).
  - Valid proxies are sorted by speed and written to `proxy_pool.txt`.
  - `mubeng` starts as a background rotating proxy process on `127.0.0.1:<random-port>`.
  - Updates `c.Proxy` and `c.Cfg.General.Proxy` so all subsequent tool execution commands route their traffic through the rotating proxy for the rest of the scan.
  - `finalizeScan()` kills the mubeng process group.

### Phase 1 — Asset Discovery (`asset_discovery.go`)
- **Step 2: `passive_enum`** (subfinder, assetfinder, sublist3r parallel run).
- **Step 3: `active_enum`** (amass active run; skip with `--skip-amass`).
- **Step 3: `amass_enum`** (active subdomain enumeration, passes configured `--resolvers` via `-rf`).
- **Step 4: `github_recon`** (github-subdomains; requires `--github-token`).
- **Step 5: `search_engine_recon`** (uncover search engine scraping for both `<domain>` and `ssl:"<domain>"`, extracting explicit URLs into `uncover_urls.txt`; resolves API keys from `config.yaml` or env vars via `ResolvedAPIKeys()` and skips gracefully when no Uncover credentials are configured; skip with `--skip-uncover`).

### Phase 2 — Validation (`validation.go`)
- **Step 6: `dns_resolution`** (dnsx validation of gathered subdomains through configured `-r`/`-ns` resolvers; seeds root apex domain, persists resolved IPs via `UpdateSubdomainsIPBulk`, mines `CNAME`/`MX`/`NS`/`TXT` target hosts, and resolves bounded DNS permutations via `buildDNSPermutations`). The consolidated subdomain list is lowercased and deduplicated before merge so casing variants never survive as separate hosts.
- **Step 7: `dns_bruteforce`** (shuffledns + massdns brute forcing plus multi-level subzone brute-forcing, followed by `dnsx` IP/CNAME resolution on newly discovered hosts; skip with `--skip-shuffledns`; auto-detects SecLists on device if `--dns-wordlist` is omitted).
- **Step 8: `port_scanning`** (naabu TCP scan; skip with `--skip-naabu`). Scans DNS-resolved hosts/unique IPs merged with Uncover IPs (`prepareNaabuInput`), expands discovered `ip:port` rows back to in-scope hostnames (`expandNaabuIPsToHosts`), merges Uncover open ports, and only forwards `socks5` proxies to Naabu.
- **Step 9: `http_probing`** (httpx probing with `-efqdn`, `-include-chain`, `-irh` on resolved subdomains + naabu-discovered ports, falling back to `all_subdomains.txt` if DNS resolution yielded nothing). The live-host list is scope-filtered (redirect destinations outside scope are dropped while in-scope redirecting `Input` hosts remain testable), deduped per host preferring `https://`, writes clean origin roots to `HttpxLiveOrigins`, harvests `-efqdn`/header/chain subdomains for re-probe, persists resolved IPs, and detects WAF/CDN signals into `c.WAFHosts`.
- **Step 10: `tls_analysis`** (tlsx certificate extraction on consolidated subs + live host ports + Naabu TLS ports; skip with `--skip-tlsx`). Extracts `SubjectCN` and SANs into subdomains, probes via `reprobeSubdomainsWithHttpx`, refreshes `c.WAFHosts`, and collects host metadata using session auth/proxy/rate options (`metadataCollectorOptions`).

### Phase 3 — Content Discovery (`content_discovery.go`, `js_deep_analysis.go`)
- **Step 11: `url_discovery`** (waybackurls + gau passive crawl; retries with `WithStdoutFilterFile` stream to attempt-scoped temp files and reconcile without truncating attempt-1 output; harvests late subdomains).
- **Step 12: `web_crawling`** (katana `-d 4 -fx -xhr -pc -fsu -jsonl` with `<out>.jsonl` form/XHR endpoint ingestion + gospider `-t 5 -m 15 --sitemap -a -r --subs`; harvests late subdomains; skip with `--skip-crawl`).
- **Step 13: `dir_fuzzing`** (ffuf directory fuzzing up to `tools.ffuf.max_hosts`, default `1000`, using `tools.ffuf.host_concurrency`, default `4`, plus top discovered base directories per host via `tools.ffuf.base_dir_cap` and targeted extensions via `tools.ffuf.extensions` on top hosts; retains partial ffuf JSON results on error/timeout; auto-detects SecLists on device if `--wordlist` is omitted). Splits `GlobalRPS` across active workers and caps WAF-flagged hosts in `c.WAFHosts` (`10` RPS ceiling). Fuzzing results write to `ffuf_discovered_urls.txt`. The total fuzzing budget (`total * workers`) is split into fair per-host time budgets (floor 30 seconds) bounded via `-maxtime`.
- **Step 14: `js_deep_analysis`** (jsluice AST URL extraction + `jsluice secrets` scanning + strict regex secret scanning with live validation + external/inline Base64 source map harvesting + `sourcesContent` endpoint/subdomain extraction; priority-ranked top-5000 JS URLs; configurable via `general.js_analysis` in config.yaml). Includes `uncover_urls.txt`, crawler, archive, and ffuf `.js`/`.mjs`/`.cjs`/`.js.map` bundles without false-positive filename exclusions on valid JS names or `.mov`/`.zip` TLDs; persists redacted `Evidence` snippets into `gf_matches` (surfaced in reports via `JSSecrets`). Late-discovered subdomains are scope-filtered, synced to DB, appended to `all_subdomains.txt`, and re-probed with `httpx`.
- **Step 15: `param_discovery`** (x8 query and POST body parameter discovery on live-checked, ROI-ranked dynamic endpoints + Katana form/XHR endpoints; skip with `--skip-x8`; auto-detects SecLists parameter list on device). Natively routes through the rotating proxy (`-x`) and uses configurable `tools.x8.max_targets` (default `150`) and `tools.x8.body_discovery` (default `true`).
- **Step 16: `url_consolidation`** (httpx live URL validation across archive, crawl, Uncover, and ffuf URLs, `open_redirect_candidates.txt` extraction prior to redirect stripping, DB-boosted ROI ranking, and URL metadata collection).

### Phase 4 — Vulnerability Scanning (`vulnerability_scanning.go`)
- **Step 17: `takeover_detection`** (Nuclei takeover checking on CNAME-filtered subdomains; runs first in Phase 4 for early alerts). CNAME data is refreshed into `intermediate_files/dnsx_cname_refresh.json` (never clobbers Step-6 `dnsx_resolved.json`; refresh honors `-r`/`-ns` resolvers); falls back to `dnsx_resolved.json` if empty. Only **validated** takeovers (HTTP signature or dangling NXDOMAIN CNAME target on a known claimable provider) are persisted atomically.
- **Step 18: `vuln_scanning`** (Nuclei infra scan against clean origins `HttpxLiveOrigins`: Pass A tech-targeted CVEs, Pass B generic misconfigs, Pass B2 `exposure` tags, Pass C `paths` scan on up to `tools.nuclei.path_scan_limit` high-value URLs, Pass D `network` scan on non-HTTP Naabu ports).
- **Step 19: `vuln_scanning_urls`** (Nuclei DAST fuzzing mode on up to `tools.nuclei.dast_max_urls` merged targets from `AllURLsLive`, `X8URLsOut`, and `OpenRedirectCandidates`; `RunNucleiDAST` automatically strips `"fuzz"` from configured `ExcludeTags` while retaining `"dos"`).
- **Step 20: `xss_scanning`** (dalfox `--context-aware` + optional `-b` blind XSS callback across merged live/x8/redirect targets, honoring `GlobalRPS` worker/delay bounds; skip with `--skip-dalfox`).

### Phase 5 — Fingerprinting (`fingerprinting.go`)
- **Step 21: `tech_waf_fingerprinting`** (reuses Step 9/reprobe `httpx_live.json` tech fingerprints into `httpx_tech.json`, probes any missing live hosts with `httpx`, persists `httpx_tech.json` into DB, and runs `nuclei` WAF fingerprint check).

---

## Critical Data Flow Invariants

### 1. High-Performance URL Stream Pipeline ($O(1)$ Memory)
To process huge URL lists (100k+ inputs) without crashing VPS systems:
- Always read inputs line-by-line using `bufio.Scanner` rather than loading entire lists into slice arrays.
- Deduplicate URLs by signature key (`urlSignatureKey()`, normalizing scheme/host/path plus sorted parameter names rather than bare paths alone) so distinct endpoints differing by query parameter name survive prioritization.
- Maintain a bounded min-heap priority queue via the standard `"container/heap"` package to cap URL sets (e.g. `dalfox.max_urls` limit). When the queue is full, lower-scoring items (determined by heuristics such as static file suffixes or missing query parameters) are evicted.

### 2. Authenticated Session Fuzzing
- Support `--cookie`, `--header` (`-H`, bound with `StringArrayVarP` so commas inside HTTP headers stay intact), and `--token` (sends Bearer token headers) flags.
- Configured globally inside `RunConfig` $\rightarrow$ injected into the command parameters formulating functions inside `pkg/tools/` for Httpx, Katana, ffuf, Nuclei, and Dalfox.
- **Secret handling & resume restoration**: the persisted run-config JSON stores auth options as presence booleans only (`custom_cookie`/`custom_token` are `true`/`false`, headers as a boolean) — never values. Resuming a scan (`wildcard --resume` or `scans resume`) restores persisted workflow options unless explicitly overridden by CLI flags, and logs a warning when auth flags must be re-supplied; the GitHub token is likewise resolved from config/env at resume time, never from state.

### 3. Scope Rules & Constraints
- **Default Domain Containment**: Even when `scope.in_scope` is omitted, wildcard workflows enforce containment to `<domain>` and `*.<domain>`. Configured `out_of_scope` and `exclude_ips` rules always apply.
- **Fail-Fast Compilation**: If a configured scope fails to compile (invalid regex), the scan aborts immediately with an error — it never falls back to permissive mode, which would silently scan targets the user excluded.
- **DB Re-Sync**: The DB subdomain table is re-synced against the scope-filtered consolidated file after every subdomain-producing step (DNS consolidation, TLS-SAN, JS extraction) so late discoveries can never leave out-of-scope rows in the database.
- **Default Anchoring**: User-provided scope patterns are automatically anchored as `^(?:PATTERN)$` (unless they already start with `^` or end with `$`) so prefix, suffix, and ungrouped top-level alternations (`foo|bar`) cannot match unintended substrings (e.g. `example.com` matching `evil-example.com`).
- **IP Target Filtering**: Bare-IP targets are denied if `in_scope` patterns are defined without permitting them, or if excluded by `exclude_ips`.

---

## Checklist for Adding or Modifying Scan Steps

### Structure & Wiring
1. **Verify inputs:** Check which files in `intermediate_files/` the step reads. If these depend on previous phases, ensure they check for file existence.
2. **Verify outputs:** Register output paths inside `Files` in `flow.go` using absolute paths. Never write files with hardcoded local paths.
3. **Step Completion Safety:** Always end step execution by marking completion only when no sub-step failed and returning `c.cancelled()` inside `flowkit.StepResult`:
   ```go
   c.markStepCompleteIfNoFailure(stepName)
   return flowkit.StepResult{Cancelled: c.cancelled()}
   ```
4. **Context Propagation (§3.8):** Any function that calls a tool, sends an HTTP request, or performs DNS resolution MUST accept `ctx context.Context` as its first parameter, and callers MUST pass `c.GoCtx`. This applies to internal sub-helpers too — not just the top-level step function. The `contextcheck` linter (enabled in `.golangci.yml`) enforces this; never invent `context.Background()` at an internal boundary to silence it — propagate the parent ctx instead.

### Skip & Cancellation
5. **CLI skip flag:** Every optional step MUST have a `--skip-<name>` flag wired through `cli/wildcard.go` → `RunConfig.Skip<Name>` → checked at the top of the step function with the standard pattern:
   ```go
   if c.SkipX {
       logger.StepHeader("Step N: Skipping X (--skip-x)")
       c.markStepCompleteIfNoFailure("step_name")
       return flowkit.StepResult{Cancelled: c.cancelled()}
   }
   ```
6. **Interactive 's' key skip:** Long-running steps (fetch loops, bulk processing) MUST listen on `c.SkipChan` during execution. Use `drainSkipSignal(c)` before starting, create a cancellable `fetchCtx`, and spawn a goroutine that cancels it on skip signal. Workers check `fetchCtx.Done()`.
7. **Partial output saving:** If a step collects data incrementally (endpoints, secrets, subdomains), it MUST flush whatever was collected so far to disk on skip or cancellation — never discard findings. Use a `writePartialOutput` helper.

### Flow Integration
8. **Scope filtering:** Any step that extracts new hosts or subdomains MUST filter them through `c.ScopeFilter` (if non-nil) before writing output:
   ```go
   if c.ScopeFilter != nil {
       keep := c.ScopeFilter.IsInScope(s) && !c.ScopeFilter.IsOutOfScope(s)
   }
   ```
9. **Data feedback:** Discovered subdomains MUST be appended to `c.F.ConsolidatedSubs` so they appear in the report. Discovered endpoints MUST be fed to `ingest.ParseEndpointsFile` so they flow into URL consolidation and ROI.
10. **DB persistence:** Findings (secrets, vulns, endpoints) MUST be stored in SQLite via the `pkg/database` layer for ROI scoring and report generation.
11. **Notifications:** High-value findings (confirmed secrets, critical vulns, takeovers) MUST trigger `c.Notifier.SendFinding(...)` so Discord/Slack/Telegram alerts fire in real time.
12. **Progress logging:** Steps processing >100 items MUST log periodic progress (e.g., every 200 items) so the user sees activity during long operations.

### Documentation
13. **Documentation Integrity (Meta-Rule):** Every time you make changes to scan pipelines, workflow steps, or execution ordering in the codebase, you **must** update this `SKILL.md` and the root `README.md` to keep all step definitions, indices, and tool configurations in sync.
