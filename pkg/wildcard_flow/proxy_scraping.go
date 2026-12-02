// Phase 0 — Proxy Scraping
//
// Automated proxy scraping, validation, and IP rotation setup.
// This step fetches free proxy lists, validates them with mubeng,
// then starts mubeng as a background rotating proxy server so all
// subsequent tools route through different IP addresses.
//
// Runs once at Step 1 to initialize the pool, then automatically revalidates
// and refreshes stale/dead proxies before downstream steps during long scans.
//
// Activation:  --auto-proxy flag (skipped otherwise)
// Override:    --proxy takes precedence (manual proxy always wins)
// Failure:     Non-fatal — scan continues without proxy on any error
package wildcard_flow

import (
	"context"
	"path/filepath"
	"time"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/flowkit"
	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/pkg/proxy_scraping"
	"github.com/vishnu303/argus/utils"
)

// stepProxyScraping scrapes free proxies, validates them, and starts a mubeng rotating proxy server.
// Returns true if the scan should be cancelled.
func stepProxyScraping(c *Ctx) flowkit.StepResult {
	const stepName = "proxy_scraping"

	// ── Skip if --proxy was explicitly set (manual always wins) ──
	if c.Proxy != "" {
		logger.StepHeader("Proxy Scraping — skipped (--proxy already set: %s)", c.Proxy)
		c.markStepCompleteIfNoFailure(stepName)
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	// ── Skip if --auto-proxy not requested ──────────────────
	if !c.AutoProxy {
		logger.StepHeader("Proxy Scraping — skipped (use --auto-proxy to enable)")
		c.markStepCompleteIfNoFailure(stepName)
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	// ── Resume check ────────────────────────────────────────
	if skipped, cancelled := c.resumeOrSkip(stepName, "Proxy Scraping + Rotation (mubeng)"); skipped {
		if !cancelled && c.AutoProxy && c.Proxy == "" && c.hasPendingStepsAfter(stepName) {
			c.restoreProxyRotatorOnResume()
		}
		return flowkit.StepResult{Cancelled: c.cancelled()}
	}

	c.runProxyScrapingAndRotation()

	c.markStepCompleteIfNoFailure(stepName)
	return flowkit.StepResult{Cancelled: c.cancelled()}
}

const minHealthyProxies = 3

func (c *Ctx) hasPendingStepsAfter(stepName string) bool {
	if c == nil || c.State == nil {
		return true
	}
	seen := false
	for _, s := range wildcardStepRegistry() {
		if s.name == stepName {
			seen = true
			continue
		}
		if seen && !c.State.IsStepCompleted(s.name) {
			return true
		}
	}
	return false
}

func (c *Ctx) proxyHarvestConfig() proxy_scraping.HarvestConfig {
	timeoutMin := 10
	maxConcurrent := 512
	proxyTypes := []string{"socks5", "http", "socks4"}

	if c.Cfg != nil {
		scrapeCfg := c.Cfg.General.ProxyScraping
		if scrapeCfg.TimeoutMin > 0 {
			timeoutMin = scrapeCfg.TimeoutMin
		}
		if scrapeCfg.MaxConcurrent > 0 {
			maxConcurrent = scrapeCfg.MaxConcurrent
		}
		if len(scrapeCfg.ProxyTypes) > 0 {
			proxyTypes = scrapeCfg.ProxyTypes
		}
	}

	return proxy_scraping.HarvestConfig{
		TimeoutMin:    timeoutMin,
		ProxyTypes:    proxyTypes,
		MaxConcurrent: maxConcurrent,
		OutputDir:     filepath.Join(c.ResultDir, "intermediate_files"),
	}
}

func (c *Ctx) proxyRotatorConfig(proxyListFile, listenAddr string) proxy_scraping.RotatorConfig {
	rotateMethod := "random"
	rotateEvery := 1
	if c.Cfg != nil {
		if c.Cfg.General.ProxyScraping.RotateMethod != "" {
			rotateMethod = c.Cfg.General.ProxyScraping.RotateMethod
		}
		if c.Cfg.General.ProxyScraping.RotateEvery > 0 {
			rotateEvery = c.Cfg.General.ProxyScraping.RotateEvery
		}
	}
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	return proxy_scraping.RotatorConfig{
		ProxyListFile: proxyListFile,
		ListenAddr:    listenAddr,
		RotateEvery:   rotateEvery,
		Method:        rotateMethod,
		Verbose:       c.Verbose,
	}
}

func (c *Ctx) proxyRefreshInterval() time.Duration {
	if c.Cfg == nil {
		return 30 * time.Minute
	}
	mins := c.Cfg.General.ProxyScraping.RefreshIntervalMin
	if mins <= 0 {
		return 0
	}
	return time.Duration(mins) * time.Minute
}

func (c *Ctx) stopRotator() {
	if c.Rotator == nil {
		return
	}
	c.Rotator.Stop()
	c.Rotator = nil
	c.applyRotatorProxy("")
}

// runProxyScrapingAndRotation scrapes proxies, validates them against the target,
// and starts a mubeng rotator.
func (c *Ctx) runProxyScrapingAndRotation() {
	if c.Rotator != nil {
		logger.Info("Stopping existing proxy rotator...")
		c.stopRotator()
	}

	harvestCfg := c.proxyHarvestConfig()
	logger.ToolStart("Proxy Scraping")

	result, harvestSkipped, harvestErr := c.runHarvestWithSkip("mubeng proxy check", func(sCtx context.Context) (*proxy_scraping.HarvestResult, error) {
		return proxy_scraping.RunHarvest(sCtx, harvestCfg)
	})
	if harvestErr != nil && !harvestSkipped {
		logger.ToolFail("Proxy Scraping", harvestErr.Error())
		return
	}
	if result == nil || result.TotalValid == 0 {
		logger.ToolSkip("Proxy Scraping", "no valid proxies found")
		return
	}

	c.ProxyTotalScraped = result.TotalScraped
	c.ProxyTotalValid = result.TotalValid

	label := ""
	if harvestSkipped {
		label = " (partial)"
	}
	logger.Success("Scraped %d proxies, %d validated%s (took %s)",
		result.TotalScraped, result.TotalValid, label,
		result.Duration.Round(time.Second))

	c.startRotatorWithPool(result.ProxyListFile, "", result.TotalValid, false)
}

func (c *Ctx) runHarvestWithSkip(label string, fn func(context.Context) (*proxy_scraping.HarvestResult, error)) (*proxy_scraping.HarvestResult, bool, error) {
	type harvestOutcome struct {
		res *proxy_scraping.HarvestResult
		err error
	}
	outcomeCh := make(chan harvestOutcome, 1)
	err := runWithSkip(c, label, func(sCtx context.Context) error {
		res, hErr := fn(sCtx)
		outcomeCh <- harvestOutcome{res: res, err: hErr}
		return hErr
	})

	var result *proxy_scraping.HarvestResult
	var harvestErr error
	select {
	case out := <-outcomeCh:
		result = out.res
		harvestErr = out.err
	default:
	}
	return result, err == ErrToolSkipped, harvestErr
}

func (c *Ctx) startRotatorWithPool(poolFile, listenAddr string, validCount int, resumed bool) {
	logger.ToolStart("mubeng")
	rotatorCfg := c.proxyRotatorConfig(poolFile, listenAddr)
	rotator, err := proxy_scraping.StartRotator(c.GoCtx, rotatorCfg)
	if err != nil {
		logger.ToolFail("mubeng", err.Error())
		return
	}

	c.Rotator = rotator
	c.ProxyLastRefreshed = time.Now()
	c.applyRotatorProxy(rotator.ProxyURL)

	if resumed {
		logger.Success("Rotating proxy restarted for resumed scan: %s (%d proxies in pool)", rotator.ProxyURL, validCount)
		return
	}
	logger.Success("Rotating proxy active: %s (%d proxies in pool, method: %s, rotate every: %d req)",
		rotator.ProxyURL, validCount, rotatorCfg.Method, rotatorCfg.RotateEvery)
}

func (c *Ctx) applyRotatorProxy(proxyURL string) {
	c.Proxy = proxyURL
	var generalCfg config.GeneralConfig
	if c.Cfg != nil {
		c.Cfg.General.Proxy = proxyURL
		generalCfg = c.Cfg.General
	} else {
		generalCfg = config.GeneralConfig{Proxy: proxyURL}
	}
	if c.Tb != nil {
		c.Tb.WithGeneral(&generalCfg)
	}
}

func (c *Ctx) restoreProxyRotatorOnResume() {
	if !utils.FileExists(c.F.ProxyPool) {
		logger.Info("  Proxy pool file not found on resume — re-scraping proxies...")
		c.runProxyScrapingAndRotation()
		return
	}

	lines, _ := utils.CountFileLines(c.F.ProxyPool)
	if lines == 0 {
		logger.Info("  Proxy pool file is empty on resume — re-scraping proxies...")
		c.runProxyScrapingAndRotation()
		return
	}

	c.startRotatorWithPool(c.F.ProxyPool, "", lines, true)
}

// ensureFreshProxy keeps the auto-proxy rotator healthy during long scans by
// checking process liveness and revalidating/refreshing the proxy pool once
// the configured refresh interval elapses.
func (c *Ctx) ensureFreshProxy() {
	if c == nil || !c.AutoProxy || c.Rotator == nil || c.cancelled() {
		return
	}

	alive := c.Rotator.IsAlive()
	interval := c.proxyRefreshInterval()
	stale := interval > 0 && !c.ProxyLastRefreshed.IsZero() && time.Since(c.ProxyLastRefreshed) >= interval
	if alive && !stale {
		return
	}

	if !alive {
		logger.Warning("Rotating proxy stopped unexpectedly — revalidating proxy pool...")
	} else {
		logger.Info("Proxy pool refresh interval (%s) reached — revalidating proxies...", interval)
	}

	c.stopRotator()
	harvestCfg := c.proxyHarvestConfig()
	res, skipped, err := c.runHarvestWithSkip("proxy pool refresh", func(sCtx context.Context) (*proxy_scraping.HarvestResult, error) {
		return proxy_scraping.RevalidateOrRefreshPool(sCtx, harvestCfg, c.F.ProxyPool, minHealthyProxies)
	})
	if err != nil && !skipped {
		logger.Warning("Proxy refresh failed (%v) — continuing without proxy", err)
		return
	}
	if res == nil || res.TotalValid == 0 {
		logger.Warning("No healthy proxies survived refresh — continuing without proxy")
		return
	}

	c.ProxyTotalValid = res.TotalValid
	c.startRotatorWithPool(res.ProxyListFile, "", res.TotalValid, false)
}
