package proxy_scraping

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/tools"
	"github.com/vishnu303/argus/utils"
)

// HarvestConfig controls the proxy scraping and validation.
type HarvestConfig struct {
	TimeoutMin      int      // max scraper runtime in minutes (default: 10)
	ProxyTypes      []string // preferred types: ["socks5","http","socks4"]
	MaxConcurrent   int      // concurrent checks (default: 256)
	OutputDir       string   // working directory for temp files and output
	CheckTimeoutSec int      // mubeng per-check timeout in seconds (default: 5)
}

// HarvestResult holds the output of a proxy scraping run.
type HarvestResult struct {
	ProxyListFile string        // path to proxy_pool.txt (one proxy per line)
	TotalScraped  int           // proxies scraped from sources
	TotalValid    int           // proxies that passed check
	AllValid      []string      // all valid proxy URLs
	Duration      time.Duration // wall-clock duration of the harvest
}

// Source URLs from the original proxy-scraper-checker template.
// L1: These slices are read-only internals and should not be mutated from outside.
var httpSources = []string{
	"https://api.proxyscrape.com/v3/free-proxy-list/get?request=getproxies&protocol=http",
	"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/refs/heads/master/http.txt",
	"https://raw.githubusercontent.com/proxifly/free-proxy-list/refs/heads/main/proxies/protocols/http/data.txt",
	"https://raw.githubusercontent.com/roosterkid/openproxylist/refs/heads/main/HTTPS_RAW.txt",
	"https://raw.githubusercontent.com/sunny9577/proxy-scraper/refs/heads/master/generated/http_proxies.txt",
	"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
	"https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt",
	"https://raw.githubusercontent.com/mertguvencli/http-proxy-list/main/proxy-list/data.txt",
	"https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt",
}

var socks4Sources = []string{
	"https://api.proxyscrape.com/v3/free-proxy-list/get?request=getproxies&protocol=socks4",
	"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/refs/heads/master/socks4.txt",
	"https://raw.githubusercontent.com/proxifly/free-proxy-list/refs/heads/main/proxies/protocols/socks4/data.txt",
	"https://raw.githubusercontent.com/roosterkid/openproxylist/refs/heads/main/SOCKS4_RAW.txt",
	"https://raw.githubusercontent.com/sunny9577/proxy-scraper/refs/heads/master/generated/socks4_proxies.txt",
	"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt",
	"https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks4.txt",
	"https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks4.txt",
}

var socks5Sources = []string{
	"https://api.proxyscrape.com/v3/free-proxy-list/get?request=getproxies&protocol=socks5",
	"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/refs/heads/master/socks5.txt",
	"https://raw.githubusercontent.com/hookzof/socks5_list/refs/heads/master/proxy.txt",
	"https://raw.githubusercontent.com/proxifly/free-proxy-list/refs/heads/main/proxies/protocols/socks5/data.txt",
	"https://raw.githubusercontent.com/roosterkid/openproxylist/refs/heads/main/SOCKS5_RAW.txt",
	"https://raw.githubusercontent.com/sunny9577/proxy-scraper/refs/heads/master/generated/socks5_proxies.txt",
	"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
	"https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks5.txt",
	"https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt",
}

// contains checks if a string is present in a slice (case-insensitive).
// If the slice is empty, it returns true to enable all protocols by default.
func contains(slice []string, val string) bool {
	if len(slice) == 0 {
		return true
	}
	for _, item := range slice {
		if strings.EqualFold(item, val) {
			return true
		}
	}
	return false
}

// RunHarvest fetches proxies, validates them with mubeng, and writes valid proxies.
func RunHarvest(ctx context.Context, cfg HarvestConfig) (*HarvestResult, error) {
	start := time.Now()

	// 1. Verify mubeng is installed
	mubengPath, err := exec.LookPath("mubeng")
	if err != nil {
		return nil, fmt.Errorf("mubeng not found: install via 'argus setup' or 'go install github.com/mubeng/mubeng@latest'")
	}

	// 2. Setup working directory
	workDir := filepath.Join(cfg.OutputDir, "proxy_scraping_work")
	if err := os.MkdirAll(workDir, 0755); err != nil {
		return nil, fmt.Errorf("cannot create proxy scraping work dir: %w", err)
	}

	// Clean up temporary working files from previous runs; keep any existing
	// validated proxy_pool.txt intact until replacement validation succeeds.
	_ = os.Remove(filepath.Join(workDir, "raw_proxies.txt"))
	_ = os.Remove(filepath.Join(workDir, "live_proxies.txt"))

	// 3. Apply timeout
	timeoutMin := cfg.TimeoutMin
	if timeoutMin <= 0 {
		timeoutMin = 10
	}
	harvestCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMin)*time.Minute)
	defer cancel()

	// 4. Phase 1: Fetch proxies from sources
	rawProxiesPath := filepath.Join(workDir, "raw_proxies.txt")
	totalScraped, err := fetchProxySources(harvestCtx, cfg.ProxyTypes, rawProxiesPath)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch proxies: %w", err)
	}

	if totalScraped == 0 {
		return &HarvestResult{Duration: time.Since(start)}, nil
	}
	logger.FileDebug("Scraped %d total proxies to %s", totalScraped, rawProxiesPath)

	// 5. Phase 2: Validate with mubeng
	liveProxiesPath := filepath.Join(workDir, "live_proxies.txt")
	allValid, err := runMubengPoolCheck(ctx, harvestCtx, mubengPath, workDir, rawProxiesPath, liveProxiesPath, cfg)
	if err != nil {
		return nil, err
	}

	// 6. Write to pool only when at least one valid proxy was verified.
	proxyListFile := writeValidatedPool(cfg.OutputDir, allValid)

	return &HarvestResult{
		ProxyListFile: proxyListFile,
		TotalScraped:  totalScraped,
		TotalValid:    len(allValid),
		AllValid:      allValid,
		Duration:      time.Since(start),
	}, nil
}

// RevalidateOrRefreshPool quickly re-checks an existing proxy pool file with mubeng.
// If at least minValid proxies remain alive, it writes the pruned pool without
// re-scraping upstream feeds; otherwise it falls back to a full RunHarvest.
func RevalidateOrRefreshPool(ctx context.Context, cfg HarvestConfig, existingPoolFile string, minValid int) (*HarvestResult, error) {
	if minValid <= 0 {
		minValid = 1
	}
	existing := readProxyLines(existingPoolFile)
	if len(existing) == 0 {
		return RunHarvest(ctx, cfg)
	}

	mubengPath, err := exec.LookPath("mubeng")
	if err != nil {
		return nil, fmt.Errorf("mubeng not found: install via 'argus setup' or 'go install github.com/mubeng/mubeng@latest'")
	}

	workDir := filepath.Join(cfg.OutputDir, "proxy_scraping_work")
	if err := os.MkdirAll(workDir, 0755); err != nil {
		return nil, fmt.Errorf("cannot create proxy scraping work dir: %w", err)
	}

	checkCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	recheckOut := filepath.Join(workDir, "recheck_live_proxies.txt")
	_ = os.Remove(recheckOut)

	start := time.Now()
	valid, err := runMubengPoolCheck(ctx, checkCtx, mubengPath, workDir, existingPoolFile, recheckOut, cfg)
	if err == nil && len(valid) >= minValid {
		poolFile := writeValidatedPool(cfg.OutputDir, valid)
		return &HarvestResult{
			ProxyListFile: poolFile,
			TotalScraped:  len(existing),
			TotalValid:    len(valid),
			AllValid:      valid,
			Duration:      time.Since(start),
		}, nil
	}

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	fallbackRes, fallbackErr := RunHarvest(ctx, cfg)
	if (fallbackErr != nil || fallbackRes == nil || fallbackRes.TotalValid == 0) && len(valid) > 0 && ctx.Err() == nil {
		if poolFile := writeValidatedPool(cfg.OutputDir, valid); poolFile != "" {
			return &HarvestResult{
				ProxyListFile: poolFile,
				TotalScraped:  len(existing),
				TotalValid:    len(valid),
				AllValid:      valid,
				Duration:      time.Since(start),
			}, nil
		}
	}
	return fallbackRes, fallbackErr
}

func runMubengPoolCheck(ctx, checkCtx context.Context, mubengPath, workDir, inputPath, outputPath string, cfg HarvestConfig) ([]string, error) {
	maxConcurrent := cfg.MaxConcurrent
	if maxConcurrent <= 0 {
		maxConcurrent = 256
	}

	logger.SubStep("Validating proxies with mubeng...")

	checkTimeoutSec := cfg.CheckTimeoutSec
	if checkTimeoutSec <= 0 {
		checkTimeoutSec = 5
	}

	cmd := exec.Command(mubengPath,
		"-f", inputPath,
		"--check",
		"--output", outputPath,
		"-g", fmt.Sprintf("%d", maxConcurrent),
		"-t", fmt.Sprintf("%ds", checkTimeoutSec),
	)
	cmd.Dir = workDir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	logPath := filepath.Join(workDir, "mubeng-check.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		return nil, fmt.Errorf("cannot create mubeng log file: %w", err)
	}
	defer logFile.Close()
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil

	if err := cmd.Start(); err != nil {
		return nil, err
	}

	if runErr := runMubengCheck(ctx, checkCtx, cmd); runErr != nil {
		logger.FileDebug("mubeng check exited with error: %v", runErr)
	}

	return readProxyLines(outputPath), nil
}

func writeValidatedPool(outputDir string, valid []string) string {
	if len(valid) == 0 {
		return ""
	}
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		logger.FileDebug("cannot create proxy pool dir: %v", err)
		return ""
	}
	candidate := filepath.Join(outputDir, "proxy_pool.txt")
	tmpFile, err := os.CreateTemp(outputDir, "proxy_pool_*.tmp")
	if err != nil {
		logger.FileDebug("cannot create temp proxy pool file: %v", err)
		return ""
	}
	tmpPath := tmpFile.Name()
	content := strings.Join(valid, "\n") + "\n"
	if _, err := tmpFile.WriteString(content); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		logger.FileDebug("cannot write temp proxy pool file: %v", err)
		return ""
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		logger.FileDebug("cannot close temp proxy pool file: %v", err)
		return ""
	}
	if err := os.Chmod(tmpPath, 0644); err != nil {
		logger.FileDebug("cannot chmod temp proxy pool file: %v", err)
	}
	if err := os.Rename(tmpPath, candidate); err != nil {
		_ = os.Remove(tmpPath)
		logger.FileDebug("cannot finalize proxy pool file: %v", err)
		return ""
	}
	return candidate
}

// runMubengCheck waits for the mubeng process to finish, stopping it
// gracefully on harvest timeout and hard-killing it on cancellation.
// ctx is the parent context used to distinguish cancellation from timeout.
func runMubengCheck(ctx, harvestCtx context.Context, cmd *exec.Cmd) error {
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var runErr error
	select {
	case runErr = <-done:
		// completed naturally
	case <-harvestCtx.Done():
		if ctx.Err() != nil {
			logger.Info("Proxy check cancelled/skipped — saving checked proxies...")
			if cmd.Process != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
			<-done
		} else {
			logger.Info("Proxy check reached timeout — stopping gracefully...")
			if cmd.Process != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGINT)
			}

			select {
			case runErr = <-done:
			case <-time.After(5 * time.Second):
				if cmd.Process != nil {
					_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				}
				runErr = <-done
			}
		}
	}
	return runErr
}

// readProxyLines returns the non-empty lines of the file at path.
// Missing or unreadable files yield an empty result.
func readProxyLines(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var lines []string
	scanner := utils.NewLargeScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// proxySource pairs a proxy list URL with its protocol.
type proxySource struct {
	url      string
	protocol string
}

// fetchProxySources concurrently fetches proxy lists and writes them to outPath.
func fetchProxySources(ctx context.Context, proxyTypes []string, outPath string) (int, error) {
	sources := collectProxySources(proxyTypes)

	var mu sync.Mutex
	uniqueProxies := make(map[string]bool)

	client := &http.Client{
		Timeout: 10 * time.Second,
	}

	var wg sync.WaitGroup
	for _, src := range sources {
		wg.Add(1)
		go func(src proxySource) {
			defer wg.Done()
			localProxies := fetchOneSource(ctx, client, src)
			mu.Lock()
			for _, p := range localProxies {
				uniqueProxies[p] = true
			}
			mu.Unlock()
		}(src)
	}

	wg.Wait()

	if len(uniqueProxies) == 0 {
		return 0, nil
	}

	var all []string
	for p := range uniqueProxies {
		all = append(all, p)
	}

	if err := os.WriteFile(outPath, []byte(strings.Join(all, "\n")+"\n"), 0644); err != nil {
		return 0, err
	}

	return len(all), nil
}

// collectProxySources builds the source list for the enabled proxy protocols.
func collectProxySources(proxyTypes []string) []proxySource {
	var sources []proxySource
	appendSources := func(urls []string, protocol string) {
		for _, u := range urls {
			sources = append(sources, proxySource{u, protocol})
		}
	}
	if contains(proxyTypes, "http") {
		appendSources(httpSources, "http")
	}
	if contains(proxyTypes, "socks4") {
		appendSources(socks4Sources, "socks4")
	}
	if contains(proxyTypes, "socks5") {
		appendSources(socks5Sources, "socks5")
	}
	return sources
}

const maxProxySourceBytes = 10 << 20 // 10 MiB cap per upstream proxy list

// fetchOneSource downloads a single proxy list and returns the parsed
// proxy URLs. Failures yield an empty result.
func fetchOneSource(ctx context.Context, client *http.Client, src proxySource) []string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", tools.RandomUA())

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil
	}

	return parseProxyLines(utils.NewLargeScanner(io.LimitReader(resp.Body, maxProxySourceBytes)), src.protocol)
}

// isValidHostPort validates a host:port pair with a numeric TCP port (1..65535).
func isValidHostPort(hp string) bool {
	host, portStr, err := net.SplitHostPort(hp)
	if err != nil || strings.TrimSpace(host) == "" {
		return false
	}
	port, err := strconv.Atoi(portStr)
	return err == nil && port >= 1 && port <= 65535
}

// parseProxyLines extracts validated proxy URLs from a line stream, tagging bare
// host:port entries with the given protocol.
func parseProxyLines(scanner *bufio.Scanner, protocol string) []string {
	var localProxies []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "<") {
			continue
		}
		if strings.Contains(line, "://") {
			if parsed, err := url.Parse(line); err == nil && parsed.Scheme != "" && isValidHostPort(parsed.Host) {
				localProxies = append(localProxies, line)
			}
			continue
		}
		if isValidHostPort(line) {
			localProxies = append(localProxies, fmt.Sprintf("%s://%s", protocol, line))
		}
	}
	if err := scanner.Err(); err != nil {
		logger.FileDebug("proxy source stream error (%s): %v", protocol, err)
	}
	return localProxies
}
