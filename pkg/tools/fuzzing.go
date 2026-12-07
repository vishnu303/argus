package tools

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/vishnu303/argus/pkg/runner"
)

func (t *ToolBox) buildFfufArgs(url string, wordlist string, outputFile string) []string {
	return t.buildFfufArgsWithRate(url, wordlist, outputFile, 0)
}

func (t *ToolBox) buildFfufArgsWithRate(url string, wordlist string, outputFile string, maxRate int) []string {
	args := []string{
		"-u", url,
		"-w", wordlist,
		"-mc", t.ffufMatchCodes(),
		"-fc", "404",
		"-ac", // auto-calibrate: detect and filter uniform responses
		"-o", outputFile,
		"-of", "json",
		"-t", strconv.Itoa(t.ffufThreads()),
		"-timeout", strconv.Itoa(t.ffufTimeout()),
	}
	args = t.appendCommon(args, appendOptions{
		uaHeader:    true,
		customHFlag: "-H",
		cookieFlag:  "-b",
		proxyFlag:   "-x",
	})
	rate := t.globalRPS()
	if maxRate > 0 && (rate == 0 || maxRate < rate) {
		rate = maxRate
	}
	if rate > 0 {
		args = append(args, "-rate", strconv.Itoa(rate))
	}
	return args
}

// RunFfufWithFUZZ runs ffuf with a FUZZ placeholder in the URL.
// No per-host timeout is applied; the caller should wrap the entire
// fuzzing loop with a single context deadline (ffuf MaxTimeout).
func (t *ToolBox) RunFfufWithFUZZ(ctx context.Context, baseURL string, wordlist string, outputFile string) error {
	return t.RunFfufWithFUZZRate(ctx, baseURL, wordlist, outputFile, 0)
}

// RunFfufWithFUZZRate runs ffuf with a FUZZ placeholder in the URL and an
// optional per-host rate ceiling (requests/sec) used by concurrent workers
// and WAF-protected target throttling.
func (t *ToolBox) RunFfufWithFUZZRate(ctx context.Context, baseURL string, wordlist string, outputFile string, maxRate int) error {
	return t.RunFfufJob(ctx, baseURL, wordlist, nil, outputFile, maxRate, 0)
}

// RunFfufJob runs ffuf with optional extensions (-e) and graceful maxtime flush (-maxtime).
func (t *ToolBox) RunFfufJob(ctx context.Context, baseURL string, wordlist string, extensions []string, outputFile string, maxRate int, maxTimeSec int) error {
	if wordlist == "" {
		return fmt.Errorf("ffuf requires a wordlist path")
	}
	// Ensure FUZZ is in URL
	url := baseURL
	if !strings.Contains(url, "FUZZ") {
		url = strings.TrimRight(baseURL, "/") + "/FUZZ"
	}
	args := t.buildFfufArgsWithRate(url, wordlist, outputFile, maxRate)
	if len(extensions) > 0 {
		args = append(args, "-e", strings.Join(extensions, ","))
	}
	if maxTimeSec > 0 {
		args = append(args, "-maxtime", strconv.Itoa(maxTimeSec))
	}
	// NoRetry: retries re-run the entire wordlist and overwrite partial -o JSON on error.
	_, err := t.Runner.Run(ctx, ToolFfuf, args, runner.WithNoRetry())
	return err
}

// RunNucleiSmartCVE runs tech-targeted CVE scanning using Nuclei's -as (automatic scan).
// Wappalyzer fingerprints each host and selects only templates matching detected technologies.
// This reduces effective template count from ~3,800 to ~100-400 per host.

// RunX8WithWordlist discovers hidden HTTP parameters using x8 and the given wordlist.
func (t *ToolBox) RunX8WithWordlist(ctx context.Context, inputFile string, outputFile string, wordlist string) error {
	return t.runX8Mode(ctx, inputFile, outputFile, wordlist, "GET", "")
}

// RunX8BodyWithWordlist probes hidden POST body parameters (urlencoded or json) using x8.
func (t *ToolBox) RunX8BodyWithWordlist(ctx context.Context, inputFile string, outputFile string, wordlist string, dataType string) error {
	if dataType == "" {
		dataType = "json"
	}
	return t.runX8Mode(ctx, inputFile, outputFile, wordlist, "POST", dataType)
}

func (t *ToolBox) runX8Mode(ctx context.Context, inputFile, outputFile, wordlist, method, dataType string) error {
	args := []string{"-u", inputFile, "-o", outputFile, "-O", "json", "-L", "--mimic-browser", "--one-worker-per-host"}
	if method != "" && !strings.EqualFold(method, "GET") {
		args = append(args, "-X", method)
	}
	if dataType != "" {
		args = append(args, "-t", dataType)
		if dataType == "json" {
			args = append(args, "-b", "{%s}")
		}
	}
	if wordlist != "" {
		if _, err := os.Stat(wordlist); err == nil {
			args = append(args, "-w", wordlist)
		}
	} else if t.General != nil && t.General.Wordlists.Parameters != "" {
		if _, err := os.Stat(t.General.Wordlists.Parameters); err == nil {
			args = append(args, "-w", t.General.Wordlists.Parameters)
		}
	}

	args = t.appendX8Headers(args)

	if p := t.proxy(); p != "" {
		args = append(args, "-x", p)
	}

	// NoRetry: a retry would re-run the full (up to 2h) discovery and append a
	// second JSON document to outputFile, invalidating whole-file parsing below.
	_, err := t.Runner.Run(ctx, ToolX8, args, runner.WithTimeout(t.x8MaxTimeout()), runner.WithNoRetry())
	return err
}
