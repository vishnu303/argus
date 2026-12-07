---
name: argus-tooling-setup
description: Use when changing external tool installation, setup flows, tool checks, config-driven parameters, or failures involving host-installed recon utilities.
---

# Argus Tooling & Setup

## When to use

Activate this skill when adding or updating external command dependencies, editing installer modules inside `pkg/setup/`, modifying setup parameters, or fixing runner execution issues.

---

## Tool Registry Structure

All external tools configured in the application are cataloged in the static registry `pkg/tools/registry.go`.
- **Install Verification:** The system uses `ToolInfo.CheckStatus() (bool, string)` to determine if a tool is active, rather than executing raw `exec.LookPath` searches.
- **Categorization Mapping:**
  - **Enum:** subfinder, assetfinder, sublist3r, amass.
  - **DNS:** dnsx, shuffledns, massdns.
  - **Probe:** httpx, tlsx, naabu.
  - **URLs:** waybackurls, gau, x8.
  - **Crawl:** katana, gospider.
  - **Analysis:** jsluice.
  - **Fuzz:** ffuf.
  - **Vuln:** nuclei, dalfox.
  - **Recon / Cloud:** uncover, metabigor, github-subdomains, cloud_enum.
  - **Util / Proxy:** anew, mubeng.

---

## Setup Execution Engine Rules

All installers within `pkg/setup/` (e.g., `go_tools.go`, `python_tools.go`, `massdns.go`) must obey these execution standards:
1. **Piped Output Wrappers:** Run command executions inside setup routines via `SetupContext.RunCommand`, `SetupContext.RunCommandInDir`, or their `*WithTimeout` variants (all enforce PGID isolation and process-group kill on timeout/cancel). These helpers automatically capture standard output/error, writing them to `~/.argus/logs/setup_<timestamp>.log`.
2. **Smart Version-Aware `--update` & `--force`:**
   - `argus setup --update` compares installed Go tool module metadata (`debug/buildinfo.ReadFile`) against `go list -e -m -json <mod>@latest` (updating outdated binaries via bounded concurrency and upgrading user-managed `~/.local/go` atomically when newer Go releases publish on `go.dev`), runs `pip install --upgrade` (`--no-cache-dir` for git VCS tools like `cloud_enum`), dynamically checks GitHub latest release for `x8` with atomic replacement (`cargo --force` fallback), checks MassDNS upstream `HEAD` commit via `git ls-remote`, checks SecLists revision stamps (`git:<sha>` / `etag:<tag>`) to avoid re-downloading 1 GB+ when unchanged, runs `nuclei -update-templates`, and warns if an earlier directory in `PATH` shadows updated user binaries.
   - `argus setup --force` (alone or with `--update`) bypasses version/revision short-circuits for full unconditional rebuilds.
   - `argus setup --tool <names>` targets specific tools or sections (`go`, `python`, `x8`, `massdns`, `seclists`, `templates`); `--skip-seclists` skips SecLists.
3. **Never hardcode paths:** Install Go tools via `go install <url>@latest`, letting Go resolve path environments. Install Python utilities via pip matching config paths. SecLists installs into `~/.argus/seclists` via atomic staging (streaming GitHub archive tarball with idle-stall detection and retries, falling back to hardened shallow `git clone` with a 30-minute timeout) and backup-safe directory swap.
4. **Prerequisite Checkers:** System utilities (such as Python pip, git, make, gcc compiler tools) must be checked in `prereqs.go` before beginning binary compilations.
5. **Go Runtime Provisioning:** If the host Go version is missing or older than 1.26, the setup package automatically installs Go to `~/.local/go` (no `sudo` required), validates the download archive using its official SHA256 checksum file, swaps atomically, and registers the local path. The setup process returns a non-zero exit code on terminal failures.

---

## Process Group Isolation (PGID Execution Invariants)

External processes launched via `pkg/runner/` (`NativeRunner`, `DockerRunner`) share `executeCmd` with:
- **Streaming & Memory Caps:** Stdout-emitting tools (`gau`, `waybackurls`, `gospider`, `assetfinder`, `jsluice`, `metabigor`) stream line-by-line via `runner.WithStdoutFilterFile` in $O(1)$ RAM so huge outputs never buffer fully in memory and partial lines survive timeouts/skips; unstreamed buffers are capacity-capped (`32 MiB` stdout, `1 MiB` stderr).
- **Smart Retry Classification:** `retryRun` checks `isPermanentError` to avoid wasting retries/delays on missing binaries, unsupported Docker stubs, or invalid CLI flags.

External processes launched by workflow runners can spawn multi-tiered child processes (e.g., subprocess shells, secondary scrapers). To prevent orphan zombie processes when scans cancel or time out:
- **Set PGID:** Standard external commands executed outside the `pkg/runner` package (e.g., custom scripts, raw command calls) must be group-isolated. Ensure you configure `Setpgid: true` inside the system attributes (`SysProcAttr`):
  ```go
  cmd := exec.CommandContext(ctx, name, args...)
  cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
  ```
- **Process Group Termination:** If a cancel signal is caught or a timeout is reached, kill the entire process group by sending `syscall.SIGKILL` targeting the negative Process ID (`-Pid`):
  ```go
  if cmd.Process != nil {
      _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
  }
  ```

---

## Setup Failure Diagnostic Guidelines

If an external installation fails:
1. Log an explicit, actionable error explaining the missing environment requirement (e.g., `"Go runtime validation failed: Go version >= 1.26 is required"`).
2. Never prompt for sudo access or attempt root execution commands.
3. Do not treat optional utility install issues (e.g., a secondary scraper failing to download) as terminal errors. Let the setup run continue, logging the dependency as missing.

---

## Validation Procedures

### Verification Pipeline:
```bash
# Validate installer packages
wsl bash -i -c "cd /mnt/c/Users/vishn/desktop/chaathan && go test ./test/pkg/setup/..."

# Compile binary verification
wsl bash -i -c "cd /mnt/c/Users/vishn/desktop/chaathan && go build -buildvcs=false -o argus ."
```

### Dry-run Command Checks:
```bash
# Run tool diagnostics checks
wsl bash -i -c "cd /mnt/c/Users/vishn/desktop/chaathan && ./argus tools check"
wsl bash -i -c "cd /mnt/c/Users/vishn/desktop/chaathan && ./argus setup --help"
```
