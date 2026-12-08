package wildcard_flow

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/utils"
)

const (
	ffufHostCap       = 1000
	paramDiscoveryCap = 150
	metadataHostCap   = 250
)

// ─────────────────────────────────────────────────────────────
// Skip-tool support
// ─────────────────────────────────────────────────────────────

// ErrToolSkipped is returned by runWithSkip when the user presses 's'.
var ErrToolSkipped = fmt.Errorf("tool skipped by user")

// resumeOrSkip checks if a step is already completed.
// If it is, it logs the resumed header and returns true with context cancelled status.
// Otherwise, it logs the normal step header and returns false.
func (c *Ctx) resumeOrSkip(stepName, stepHeader string) (bool, bool) {
	if c.State != nil && c.State.IsStepCompleted(stepName) {
		logger.StepHeader("%s [RESUMED — skipping]", stepHeader)
		return true, c.cancelled()
	}
	logger.StepHeader("%s", stepHeader)
	return false, false
}

// markStepCompleteIfNoFailure marks the step as completed in the StateManager
// only if it did not fail during this run and the scan has not been cancelled.
// Historical FailedSteps entries from an earlier run are cleared by MarkStepComplete.
func (c *Ctx) markStepCompleteIfNoFailure(stepName string) {
	if c.StateMgr == nil || c.State == nil || c.cancelled() {
		return
	}
	if c.stepFailedThisRun != nil && c.stepFailedThisRun[stepName] {
		return
	}
	_ = c.StateMgr.MarkStepComplete(c.State, stepName)
}

// markStepFailedSafe marks a step failed only when state tracking is active.
func (c *Ctx) markStepFailedSafe(stepName string, stepErr error) {
	if c.StateMgr == nil || c.State == nil || stepErr == nil {
		return
	}
	// A user cancellation (Ctrl-C / signal) aborts the running tool with a
	// context error — that is an interruption, not a failure. Marking the
	// step failed would break resume semantics; leave it incomplete instead.
	if c.cancelled() {
		return
	}
	if c.stepFailedThisRun == nil {
		c.stepFailedThisRun = make(map[string]bool)
	}
	c.stepFailedThisRun[stepName] = true
	_ = c.StateMgr.MarkStepFailed(c.State, stepName, stepErr)
}

// markStepCompleteSafe marks a step complete only when state tracking is active
// and the scan has not been cancelled.
func (c *Ctx) markStepCompleteSafe(stepName string) {
	if c.StateMgr == nil || c.State == nil || c.cancelled() {
		return
	}
	_ = c.StateMgr.MarkStepComplete(c.State, stepName)
}

// runWithSkip executes fn in a goroutine and monitors the skip channel.
// If the user presses 's', fn's context is cancelled and ErrToolSkipped
// is returned. Parent cancellation propagates as ctx.Err().
func runWithSkip(c *Ctx, toolName string, fn func(ctx context.Context) error) error {
	_, err := runWithSkipTracked(c, toolName, fn)
	return err
}

// runWithSkipTracked behaves like runWithSkip and also reports whether fn
// finished before the grace window elapsed. Callers that perform destructive
// in-place rewrites of tool output files can skip rewriting when settled is false
// to avoid racing with an unresponsive child goroutine.
func runWithSkipTracked(c *Ctx, toolName string, fn func(ctx context.Context) error) (bool, error) {
	drainSkipSignal(c)

	toolCtx, toolCancel := context.WithCancel(c.GoCtx)
	defer toolCancel()

	done := make(chan error, 1)
	go func() {
		done <- fn(toolCtx)
	}()

	select {
	case err := <-done:
		return true, err
	case <-c.SkipChan:
		toolCancel()
		logger.Skip("Skipped %s — continuing with next tool", toolName)
		select {
		case <-done:
			return true, ErrToolSkipped
		case <-time.After(3 * time.Second):
			// Tool ignored cancellation or hung on I/O, proceed anyway
			return false, ErrToolSkipped
		}
	case <-c.GoCtx.Done():
		toolCancel()
		select {
		case <-done:
			return true, c.GoCtx.Err()
		case <-time.After(3 * time.Second):
			return false, c.GoCtx.Err()
		}
	}
}

// drainSkipSignal discards any pending skip signal before starting a tool,
// so leftover signals from a previous step don't immediately skip the next.
func drainSkipSignal(c *Ctx) {
	for {
		select {
		case <-c.SkipChan:
		default:
			return
		}
	}
}

// ─────────────────────────────────────────────────────────────
// File helpers
// ─────────────────────────────────────────────────────────────

// hostInScope reports whether a hostname is inside the scan scope. Explicit
// out-of-scope rules and IP exclusions always reject matching targets. When
// explicit in-scope patterns are configured, they define what is allowed;
// otherwise (the default empty in_scope config), only the target domain and its
// subdomains qualify. With neither ScopeFilter nor Domain set, everything
// passes (used only by unit fixtures).
func (c *Ctx) hostInScope(host string) bool {
	if c == nil {
		return true
	}
	host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if host == "" {
		return false
	}
	if c.ScopeFilter != nil {
		if c.ScopeFilter.IsOutOfScope(host) || c.ScopeFilter.IsIPExcluded(host) {
			return false
		}
		if c.ScopeFilter.HasExplicitInScope() {
			return c.ScopeFilter.IsInScope(host)
		}
	}
	if c.Domain == "" {
		return true
	}
	domain := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(c.Domain, ".")))
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func (c *Ctx) portAllowed(port int) bool {
	if c == nil || c.ScopeFilter == nil || port <= 0 {
		return true
	}
	return c.ScopeFilter.IsPortAllowed(port)
}

func (c *Ctx) ipAllowed(ip string) bool {
	if c == nil || c.ScopeFilter == nil {
		return true
	}
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return true
	}
	return !c.ScopeFilter.IsIPExcluded(ip)
}

// targetHostOrIPInScope reports whether a hostname or bare IP target is inside
// scan scope. Bare IPs cannot match domain suffixes, so in default domain mode
// they are allowed unless blocked by IP exclusions or out-of-scope rules; when
// explicit in-scope patterns are configured, bare IPs must satisfy them.
func (c *Ctx) targetHostOrIPInScope(target string) bool {
	if c == nil {
		return true
	}
	norm := strings.Trim(strings.ToLower(strings.TrimSpace(strings.TrimSuffix(target, "."))), "[]")
	if norm == "" {
		return false
	}
	if net.ParseIP(norm) != nil {
		if !c.ipAllowed(norm) {
			return false
		}
		if c.ScopeFilter != nil {
			if c.ScopeFilter.IsOutOfScope(norm) {
				return false
			}
			if c.ScopeFilter.HasExplicitInScope() {
				return c.ScopeFilter.IsInScope(norm)
			}
		}
		return true
	}
	return c.hostInScope(norm)
}

func (c *Ctx) urlInScope(u *url.URL) bool {
	if u == nil {
		return false
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return false
	}
	if u.Hostname() == "" || !c.hostInScope(u.Hostname()) {
		return false
	}
	port := effectiveURLPort(u)
	return c.portAllowed(port)
}

func effectiveURLPort(u *url.URL) int {
	if u == nil {
		return 0
	}
	if p := u.Port(); p != "" {
		if port, err := strconv.Atoi(p); err == nil && port > 0 {
			return port
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return 80
	case "https":
		return 443
	default:
		return 0
	}
}

// withScopedTempFile filters src line-by-line using keep and returns either src
// (when c is nil and no filter is needed) or a temporary file path with cleanup.
func withScopedTempFile(src string, keep func(string) bool) (string, func(), error) {
	in, err := os.Open(src)
	if err != nil {
		return "", func() {}, err
	}
	defer in.Close()

	tmp, err := os.CreateTemp("", "argus-scoped-*")
	if err != nil {
		return "", func() {}, err
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	scanner := utils.NewLargeScanner(in)
	for scanner.Scan() {
		line := scanner.Text()
		if keep(line) {
			if _, wErr := fmt.Fprintln(tmp, line); wErr != nil {
				tmp.Close()
				cleanup()
				return "", func() {}, wErr
			}
		}
	}
	if sErr := scanner.Err(); sErr != nil {
		tmp.Close()
		cleanup()
		return "", func() {}, sErr
	}
	if cErr := tmp.Close(); cErr != nil {
		cleanup()
		return "", func() {}, cErr
	}
	return tmpPath, cleanup, nil
}

// filterHttpxFileToScope returns a scoped temp copy of an httpx JSONL file
// respecting host, IP exclusion, and AllowedPorts rules.
func (c *Ctx) filterHttpxFileToScope(src string) (string, func(), error) {
	if c == nil || (c.ScopeFilter == nil && c.Domain == "") {
		return src, func() {}, nil
	}
	return withScopedTempFile(src, func(line string) bool {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			return false
		}
		var rec struct {
			URL  string `json:"url"`
			Host string `json:"host"`
		}
		if err := json.Unmarshal([]byte(trimmed), &rec); err != nil {
			return false
		}
		u, err := url.Parse(strings.TrimSpace(rec.URL))
		if err != nil || !c.urlInScope(u) {
			return false
		}
		if ip := strings.TrimSpace(rec.Host); net.ParseIP(ip) != nil && !c.ipAllowed(ip) {
			return false
		}
		return true
	})
}

// filterUncoverFileToScope returns a scoped temp copy of an uncover JSONL file.
func (c *Ctx) filterUncoverFileToScope(src string) (string, func(), error) {
	if c == nil || (c.ScopeFilter == nil && c.Domain == "") {
		return src, func() {}, nil
	}
	return withScopedTempFile(src, func(line string) bool {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			return false
		}
		var rec struct {
			Host string `json:"host"`
			IP   string `json:"ip"`
			Port int    `json:"port"`
		}
		if err := json.Unmarshal([]byte(trimmed), &rec); err != nil {
			return false
		}
		if !c.ipAllowed(rec.IP) || !c.portAllowed(rec.Port) {
			return false
		}
		if host := strings.TrimSpace(rec.Host); host != "" {
			return c.hostInScope(host)
		}
		ip := strings.TrimSpace(rec.IP)
		return ip != "" && c.targetHostOrIPInScope(ip)
	})
}

// isDefaultSchemePort reports whether port is the well-known port for scheme.
func isDefaultSchemePort(scheme, port string) bool {
	return (scheme == "http" && port == "80") || (scheme == "https" && port == "443")
}

// hostURLKey returns the dedup key for a host URL: lowercased hostname,
// suffixed with the port when it is not the scheme's default.
func hostURLKey(u *url.URL) string {
	key := strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" && !isDefaultSchemePort(u.Scheme, port) {
		key += ":" + port
	}
	return key
}

// collectLiveHostTargetsFromHttpx reads a JSONL httpx output file and writes
// unique in-scope host URLs to outputFile. When httpx follows a cross-host
// redirect, both the final landing target and the original in-scope input
// origin are retained so redirecting hosts are not lost before fuzzing/scanning.
// Redirect destinations outside scope are dropped, and a host seen under both
// http:// and https:// is kept once (https preferred). Explicit host:port
// variants stay separate targets. Returns the number written.
func collectLiveHostTargetsFromHttpx(c *Ctx, inputFile, outputFile string) int {
	file, err := os.Open(inputFile)
	if err != nil {
		return 0
	}
	defer file.Close()

	best := make(map[string]string)
	var order []string
	addTarget := func(u *url.URL, raw string) {
		if u == nil || u.Hostname() == "" || !c.urlInScope(u) {
			return
		}
		key := hostURLKey(u)
		existing, ok := best[key]
		if !ok {
			best[key] = raw
			order = append(order, key)
			return
		}
		if strings.HasPrefix(existing, "http://") && strings.HasPrefix(raw, "https://") {
			best[key] = raw
		}
	}

	scanner := utils.NewLargeScanner(file)
	seenRaw := make(map[string]bool)
	for scanner.Scan() {
		recordHttpxTargetLine(scanner.Text(), seenRaw, addTarget)
	}
	if err := scanner.Err(); err != nil {
		logger.Warning("httpx JSONL scanner error (some lines may have been skipped): %v", err)
	}

	return writeLiveTargetsAndOrigins(c, outputFile, order, best)
}

func recordHttpxTargetLine(line string, seenRaw map[string]bool, addTarget func(*url.URL, string)) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	var result struct {
		URL   string `json:"url"`
		Input string `json:"input"`
	}
	if json.Unmarshal([]byte(line), &result) != nil || result.URL == "" || seenRaw[result.URL] {
		return
	}
	seenRaw[result.URL] = true
	u, err := url.Parse(result.URL)
	if err != nil {
		return
	}
	addTarget(u, result.URL)
	if inURL := deriveInputOriginURL(result.Input, u); inURL != nil {
		addTarget(inURL, inURL.String())
	}
}

func writeLiveTargetsAndOrigins(c *Ctx, outputFile string, order []string, best map[string]string) int {
	f, err := os.Create(outputFile)
	if err != nil {
		return 0
	}
	defer f.Close()

	origins := make([]string, 0, len(order))
	seenOrigin := make(map[string]bool, len(order))
	for _, key := range order {
		targetURL := best[key]
		fmt.Fprintln(f, targetURL)
		if u, pErr := url.Parse(targetURL); pErr == nil {
			origin := canonicalOriginURL(u)
			if origin != "" && !seenOrigin[origin] {
				seenOrigin[origin] = true
				origins = append(origins, origin)
			}
		}
	}
	if c != nil && outputFile == c.F.HttpxLiveHosts && c.F.HttpxLiveOrigins != "" {
		_ = utils.WriteLines(c.F.HttpxLiveOrigins, origins)
	}
	return len(order)
}

func deriveInputOriginURL(rawInput string, landed *url.URL) *url.URL {
	rawInput = strings.TrimSpace(rawInput)
	if rawInput == "" || landed == nil {
		return nil
	}
	candidate := rawInput
	if !strings.Contains(candidate, "://") {
		scheme := landed.Scheme
		if strings.HasSuffix(candidate, ":80") {
			scheme = "http"
		} else if scheme == "" {
			scheme = "https"
		}
		candidate = scheme + "://" + candidate
	}
	inURL, err := url.Parse(candidate)
	if err != nil || inURL.Hostname() == "" {
		return nil
	}
	if hostURLKey(inURL) == hostURLKey(landed) {
		return nil
	}
	inURL.Path = ""
	inURL.RawQuery = ""
	inURL.Fragment = ""
	return inURL
}

func canonicalOriginURL(u *url.URL) string {
	if u == nil || u.Scheme == "" || u.Hostname() == "" {
		return ""
	}
	hostPort := strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" && !isDefaultSchemePort(u.Scheme, port) {
		hostPort = net.JoinHostPort(hostPort, port)
	}
	return strings.ToLower(u.Scheme) + "://" + hostPort
}

// dedupeHostURLsFile rewrites a host URL list file in place, keeping one URL
// per host key (https preferred over http; explicit non-default ports stay
// separate). Unparseable lines are dropped.
func dedupeHostURLsFile(filePath string) {
	lines, err := utils.ReadNonEmptyLines(filePath)
	if err != nil || len(lines) == 0 {
		return
	}
	best := make(map[string]string)
	var order []string
	for _, line := range lines {
		u, err := url.Parse(strings.TrimSpace(line))
		if err != nil || u.Hostname() == "" {
			continue
		}
		key := hostURLKey(u)
		existing, ok := best[key]
		if !ok {
			best[key] = strings.TrimSpace(line)
			order = append(order, key)
			continue
		}
		if strings.HasPrefix(existing, "http://") && strings.HasPrefix(strings.TrimSpace(line), "https://") {
			best[key] = strings.TrimSpace(line)
		}
	}
	out := make([]string, 0, len(order))
	for _, key := range order {
		out = append(out, best[key])
	}
	writeStringLinesFile(filePath, out)
}

func syncHttpxLiveOrigins(liveHostsFile, liveOriginsFile string) {
	if liveHostsFile == "" || liveOriginsFile == "" || !utils.FileExists(liveHostsFile) {
		return
	}
	lines, err := utils.ReadNonEmptyLines(liveHostsFile)
	if err != nil {
		return
	}
	origins := make([]string, 0, len(lines))
	seen := make(map[string]bool, len(lines))
	for _, l := range lines {
		if u, pErr := url.Parse(strings.TrimSpace(l)); pErr == nil {
			if origin := canonicalOriginURL(u); origin != "" && !seen[origin] {
				seen[origin] = true
				origins = append(origins, origin)
			}
		}
	}
	_ = utils.WriteLines(liveOriginsFile, origins)
}

// extractUncoverHosts reads an uncover JSONL output file and writes unique
// hostnames (one per line) to outputFile. Returns the number written.
// This converts Uncover's JSON format into a plain-text list that can be
// merged into all_subdomains.txt by stepDNSConsolidation (Step 6).
func extractUncoverHosts(uncoverJSON, outputFile string, targetDomain string, c *Ctx) int {
	type uncoverLine struct {
		Host string `json:"host"`
		IP   string `json:"ip"`
		Port int    `json:"port"`
	}

	f, err := os.Open(uncoverJSON)
	if err != nil {
		return 0
	}
	defer f.Close()

	out, err := os.Create(outputFile)
	if err != nil {
		return 0
	}
	defer out.Close()

	targetDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(targetDomain), "."))
	seen := make(map[string]bool)
	count := 0
	scanner := utils.NewLargeScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec uncoverLine
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if c != nil && (!c.ipAllowed(rec.IP) || !c.portAllowed(rec.Port)) {
			continue
		}
		host := rec.Host
		if host == "" {
			host = rec.IP
		}
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if host == "" || seen[host] {
			continue
		}
		// Validate that the host is a valid domain and is in-scope
		if utils.ValidateDomain(host) != nil {
			continue
		}
		if c != nil {
			if !c.hostInScope(host) {
				continue
			}
		} else if targetDomain != "" && host != targetDomain && !strings.HasSuffix(host, "."+targetDomain) {
			continue
		}
		seen[host] = true
		fmt.Fprintln(out, host)
		count++
	}
	return count
}

// extractUncoverURLs writes valid in-scope explicit URLs surfaced by uncover JSONL to outputFile.
func extractUncoverURLs(uncoverJSON, outputFile, targetDomain string, c *Ctx) int {
	type uncoverLine struct {
		URL  string `json:"url"`
		IP   string `json:"ip"`
		Port int    `json:"port"`
	}
	f, err := os.Open(uncoverJSON)
	if err != nil {
		return 0
	}
	defer f.Close()

	seen := make(map[string]bool)
	var urls []string
	sc := utils.NewLargeScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec uncoverLine
		if json.Unmarshal([]byte(line), &rec) != nil || !utils.IsValidHTTPURL(rec.URL) {
			continue
		}
		if c != nil && (!c.ipAllowed(rec.IP) || !c.portAllowed(rec.Port)) {
			continue
		}
		if parsed, err := url.Parse(rec.URL); err == nil && parsed.Hostname() != "" {
			if (c != nil && c.urlInScope(parsed)) || (c == nil && (targetDomain == "" || strings.EqualFold(parsed.Hostname(), targetDomain) || strings.HasSuffix(strings.ToLower(parsed.Hostname()), "."+strings.ToLower(targetDomain)))) {
				if !seen[rec.URL] {
					seen[rec.URL] = true
					urls = append(urls, rec.URL)
				}
			}
		}
	}
	if len(urls) > 0 {
		_ = utils.WriteLines(outputFile, urls)
	}
	return len(urls)
}

type uncoverNaabuRecord struct {
	Host string `json:"host"`
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

// extractUncoverNaabuTargets returns valid in-scope IPs (for Naabu input) and explicit
// host:port strings discovered by Uncover (to enrich NaabuOut).
func extractUncoverNaabuTargets(uncoverJSON string, c *Ctx) ([]string, []string) {
	if !utils.FileExists(uncoverJSON) {
		return nil, nil
	}
	f, err := os.Open(uncoverJSON)
	if err != nil {
		return nil, nil
	}
	defer f.Close()

	var ips, hostPorts []string
	seenIP := make(map[string]bool)
	seenHP := make(map[string]bool)
	sc := utils.NewLargeScanner(f)
	for sc.Scan() {
		var rec uncoverNaabuRecord
		if json.Unmarshal([]byte(strings.TrimSpace(sc.Text())), &rec) != nil {
			continue
		}
		collectUncoverNaabuRecord(c, rec, seenIP, seenHP, &ips, &hostPorts)
	}
	return ips, hostPorts
}

func collectUncoverNaabuRecord(c *Ctx, rec uncoverNaabuRecord, seenIP, seenHP map[string]bool, ips, hostPorts *[]string) {
	ip := strings.TrimSpace(rec.IP)
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Host), "."))
	ipOK := net.ParseIP(ip) != nil && (c == nil || c.ipAllowed(ip))
	if ipOK && !seenIP[ip] && uncoverIPInScope(c, host, ip) {
		seenIP[ip] = true
		*ips = append(*ips, ip)
	}
	if rec.Port < 1 || rec.Port > 65535 {
		return
	}
	if c != nil && (!c.portAllowed(rec.Port) || !c.ipAllowed(ip)) {
		return
	}
	target := host
	if target == "" {
		target = ip
	}
	if target == "" || (c != nil && !c.targetHostOrIPInScope(target)) {
		return
	}
	hp := net.JoinHostPort(target, strconv.Itoa(rec.Port))
	if !seenHP[hp] {
		seenHP[hp] = true
		*hostPorts = append(*hostPorts, hp)
	}
}

func uncoverIPInScope(c *Ctx, host, ip string) bool {
	if c == nil {
		return true
	}
	if host != "" {
		return c.hostInScope(host)
	}
	return c.targetHostOrIPInScope(ip)
}

func (c *Ctx) filterURLTextFileToScope(src string) (string, func(), error) {
	if c == nil || (c.ScopeFilter == nil && c.Domain == "") {
		return src, func() {}, nil
	}
	return withScopedTempFile(src, func(line string) bool {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			return false
		}
		u, err := url.Parse(fields[0])
		if err != nil {
			return false
		}
		return c.urlInScope(u)
	})
}

func (c *Ctx) filterEndpointsFileToScope(src string) (string, func(), error) {
	if c == nil || (c.ScopeFilter == nil && c.Domain == "") {
		return src, func() {}, nil
	}
	return withScopedTempFile(src, func(line string) bool {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			return false
		}
		rawURL := trimmed
		if parts := strings.Fields(trimmed); len(parts) >= 2 && utils.IsHTTPMethod(parts[0]) {
			rawURL = parts[1]
		}
		if strings.HasPrefix(rawURL, "/") {
			return true
		}
		u, err := url.Parse(rawURL)
		if err != nil || u.Scheme == "" || u.Hostname() == "" {
			if strings.Contains(rawURL, "://") {
				return false
			}
			// Check schemeless host:port/path or relative endpoints cleanly.
			if u2, err2 := url.Parse("https://" + rawURL); err2 == nil && u2.Hostname() != "" && strings.Contains(u2.Hostname(), ".") {
				return c.urlInScope(u2)
			}
			return true
		}
		return c.urlInScope(u)
	})
}

func (c *Ctx) filterNaabuFileInPlace(filePath string) {
	if c == nil || (c.ScopeFilter == nil && c.Domain == "") || !utils.FileExists(filePath) {
		return
	}
	_ = utils.FilterFileLines(filePath, func(line string) bool {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			return false
		}
		var host, ip string
		var port int
		if strings.HasPrefix(trimmed, "{") {
			var rec struct {
				Host string `json:"host"`
				IP   string `json:"ip"`
				Port int    `json:"port"`
			}
			if err := json.Unmarshal([]byte(trimmed), &rec); err != nil {
				return false
			}
			ip = rec.IP
			port = rec.Port
			host = rec.Host
			if host == "" {
				host = ip
			}
		} else {
			h, pStr, err := net.SplitHostPort(trimmed)
			if err != nil {
				return false
			}
			p, err := strconv.Atoi(pStr)
			if err != nil {
				return false
			}
			host = h
			port = p
			if net.ParseIP(h) != nil {
				ip = h
			}
		}
		return c.ipAllowed(ip) && c.portAllowed(port) && c.targetHostOrIPInScope(host)
	})
}

// ─────────────────────────────────────────────────────────────
// CNAME filtering for takeover detection
// ─────────────────────────────────────────────────────────────

// filterCNAMESubdomains reads dnsx_resolved.json and extracts subdomains
// that have CNAME records. Only these are real takeover candidates — a
// subdomain with only A/AAAA records can't be taken over via dangling CNAME.
func filterCNAMESubdomains(dnsxJSONFile, outputFile string) int {
	file, err := os.Open(dnsxJSONFile)
	if err != nil {
		return 0
	}
	defer file.Close()

	out, err := os.Create(outputFile)
	if err != nil {
		return 0
	}
	defer out.Close()

	type dnsxRecord struct {
		Host  string   `json:"host"`
		CNAME []string `json:"cname"`
	}

	seen := make(map[string]bool)
	count := 0
	scanner := utils.NewLargeScanner(file)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec dnsxRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if len(rec.CNAME) == 0 || rec.Host == "" {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(rec.Host))
		if seen[host] {
			continue
		}
		seen[host] = true
		fmt.Fprintln(out, host)
		count++
	}
	return count
}
