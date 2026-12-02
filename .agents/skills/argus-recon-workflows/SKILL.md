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
  - Initializes the pool at Step 1 (and skips re-scraping on resume when no pending steps remain), then monitors `Rotator.IsAlive()` and periodically revalidates/refreshes stale proxies via `RevalidateOrRefreshPool` (controlled by `general.proxy_scraping.refresh_interval_min`, default `30` minutes) before subsequent steps.
  - `proxy-scraper-checker` scrapes 100+ public proxy feeds and validates each against `https://<target-domain>` (10-minute default timeout).
  - Valid proxies are sorted by speed and written to `proxy_pool.txt`.
  - `mubeng` starts as a background rotating proxy process on `127.0.0.1:<random-port>`.
  - Updates `c.Proxy` and `c.Cfg.General.Proxy` so all subsequent tool execution commands route their traffic through the rotating proxy for the rest of the scan.
  - `finalizeScan()` kills the mubeng process group.

### Phase 1 — Asset Discovery (`asset_discovery.go`)
- **Step 2: `passive_enum`** (subfinder, assetfinder, sublist3r parallel run).
- **Step 3: `active_enum`** (amass active run; skip with `--skip-amass`).
- **Step 4: `github_recon`** (github-subdomains; requires `--github-token`).
- **Step 5: `search_engine_recon`** (uncover search engine scraping; skip with `--skip-uncover`).

### Phase 2 — Validation (`validation.go`)
- **Step 6: `dns_resolution`** (dnsx validation of gathered subdomains; dnsx runs through the configured resolver list via `-r <resolvers.txt>`). The consolidated subdomain list is lowercased and deduplicated before merge so casing variants never survive as separate hosts.
- **Step 7: `dns_bruteforce`** (shuffledns + massdns brute forcing; skip with `--skip-shuffledns`; auto-detects SecLists on device if `--dns-wordlist` is omitted).
- **Step 8: `port_scanning`** (naabu TCP scan; skip with `--skip-naabu`). Scans DNS-resolved hosts/unique IPs (`prepareNaabuInput` from `dnsx_resolved.json` + `shuffledns_bruteforce.txt`, falling back to `all_subdomains.txt` when DNS resolution yielded nothing), then expands discovered `ip:port` rows back to in-scope hostnames (`expandNaabuIPsToHosts`) before ingestion and subsequent HTTP probing.
- **Step 9: `http_probing`** (httpx probing for live web servers on resolved subdomains + naabu-discovered ports, falling back to `all_subdomains.txt` if DNS resolution yielded nothing). The live-host list is scope-filtered (redirect destinations outside scope are dropped) and deduped per host preferring `https://` over `http://`; explicit `host:port` variants (naabu discoveries) stay separate targets. Passively detects WAF/CDN signals into `c.WAFHosts`.
- **Step 10: `tls_analysis`** (tlsx certificate extraction; skip with `--skip-tlsx`). Extracts newly discovered subdomains from SANs, probes them via shared `reprobeSubdomainsWithHttpx`, and merges them back. Refreshes `c.WAFHosts` from `httpx_live.json` + `host_metadata` headers so active fuzzers adapt early.

### Phase 3 — Content Discovery (`content_discovery.go`, `js_deep_analysis.go`)
- **Step 11: `url_discovery`** (waybackurls + gau passive crawl).
- **Step 12: `web_crawling`** (katana + gospider crawling; skip with `--skip-crawl`).
- **Step 13: `dir_fuzzing`** (ffuf directory fuzzing on up to 1000 live hosts using a concurrent host worker pool via `tools.ffuf.host_concurrency`, default `4`; runs before `js_deep_analysis` so fuzzed `.js`/URL discoveries feed JS extraction; auto-detects SecLists on device if `--wordlist` is omitted). Splits `GlobalRPS` across active workers and caps WAF-flagged hosts in `c.WAFHosts` (`10` RPS ceiling). Fuzzing results write to `ffuf_discovered_urls.txt`. The total fuzzing budget (`total * workers`) is split into fair per-host time budgets (floor 2 minutes) so early hosts cannot starve the rest; when the floor pushes host count × floor past the budget, the ROI-ranked list is truncated to the hosts that fit.
- **Step 14: `js_deep_analysis`** (jsluice AST-based JS URL/object extraction + strict-format secret scanning with live validation + source map harvesting + subdomain extraction; priority-ranked top-5000 JS URLs; configurable via `general.js_analysis` in config.yaml). JS URLs are gathered from live crawlers/ffuf first and archive outputs (`waybackurls`/`gau`), filtering archive-only URLs to confirmed live hosts when available, deduplicating cache-buster query variants by path, and boosting live-source bundles ahead of archives before capping. Secret validation is provider-correct: AWS keys are verified with a SigV4-signed STS call (a bare 403 never confirms), JWTs are never marked confirmed, and Slack webhooks are probed non-destructively. Provider-validatable patterns (aws-keys, github, stripe, google-api, slack-webhook, firebase, jwt) are ranked ahead of generic ones before the validation limit is applied, and the same false-positive context gate (Datadog RUM tokens etc.) runs on both JS bodies and source-map contents. Source-map candidates honor both modern `//# sourceMappingURL=` and legacy `//@ sourceMappingURL=` directives plus the `.map` fallback. Firebase secrets match both legacy `*.firebaseio.com` and current `*.firebasedatabase.app` RTDB domains. Late-discovered subdomains are scope-filtered, synced to the subdomains table with source `js`, appended to `all_subdomains.txt` without duplicates, and newly discovered JS subdomains are re-probed with `httpx` via `reprobeSubdomainsWithHttpx` so live hosts merge into `httpx_live_hosts.txt` and `httpx_live.json`.
- **Step 15: `param_discovery`** (x8 parameter discovery; skip with `--skip-x8`; auto-detects SecLists parameter list on device). Natively routes through the rotating proxy using direct proxy arguments `-x`. Targets ONLY curated dynamic endpoints (extracted from crawls, scope-filtered, archive URLs filtered to live hosts, static-extension URLs rejected) and fuzzed directory URLs, completely bypassing flat live hostlists; pre-checks a wider candidate pool (`4x` cap) with `httpx` when available so dead archive URLs don't waste slots, then ranks live candidates by ROI score before the 150-target cap.
- **Step 16: `url_consolidation`** (httpx live URL validation and ROI metadata collection).

### Phase 4 — Vulnerability Scanning (`vulnerability_scanning.go`)
- **Step 17: `takeover_detection`** (Nuclei takeover checking on CNAME-filtered subdomains; runs first in Phase 4 for early alerts). CNAME data is refreshed into `intermediate_files/dnsx_cname_refresh.json` (never clobbers Step-6 `dnsx_resolved.json`; refresh also honors the `-r` resolver list); falls back to `dnsx_resolved.json` if the refresh yields 0 CNAME records. Only **validated** takeovers are ever persisted: every candidate is re-verified (CNAME + HTTP fingerprint) before DB ingestion, the validated file is rewritten atomically (temp file + rename), and if validation fails or is cancelled the step fails without parsing the unvalidated output.
- **Step 18: `vuln_scanning`** (Nuclei infra scan: CVE check + misconfigs).
- **Step 19: `vuln_scanning_urls`** (Nuclei DAST fuzzing mode on consolidated URL lists; `RunNucleiDAST` automatically strips `"fuzz"` from configured `ExcludeTags` while retaining `"dos"`).
- **Step 20: `xss_scanning`** (dalfox parameter fuzzing; skip with `--skip-dalfox`).

### Phase 5 — Fingerprinting (`fingerprinting.go`)
- **Step 21: `tech_waf_fingerprinting`** (reuses Step 9/reprobe `httpx_live.json` tech fingerprints into `httpx_tech.json` and only probes missing live hosts with `httpx`, plus `nuclei` WAF fingerprint check; runs last to prevent active WAF probes from triggering lockouts earlier).

---

## Critical Data Flow Invariants

### 1. High-Performance URL Stream Pipeline ($O(1)$ Memory)
To process huge URL lists (100k+ inputs) without crashing VPS systems:
- Always read inputs line-by-line using `bufio.Scanner` rather than loading entire lists into slice arrays.
- Deduplicate URL paths by formatting path keys (`pathKey()`), storing only unique query formats in memory maps.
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
