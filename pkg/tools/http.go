package tools

import (
	"context"
	"strconv"
	"strings"

	"github.com/vishnu303/argus/pkg/runner"
	"github.com/vishnu303/argus/utils"
)

func (t *ToolBox) RunGau(ctx context.Context, domain string, outputFile string) error {
	args := []string{
		"--providers", "wayback,commoncrawl,otx,urlscan",
		"--subs",
		"--threads", "3",
		"--blacklist", "png,jpg,jpeg,gif,svg,ico,css,woff,woff2,ttf,eot",
		domain,
	}
	args = t.appendProxy(args, "--proxy")
	output, err := t.Runner.Run(ctx, ToolGau, args,
		runner.WithTimeout(t.gauMaxTimeout()),
		runner.WithStdoutFilterFile(outputFile, utils.IsValidHTTPURL),
	)
	// Fallback for mock runners (tests) that return buffered stdout directly.
	output = utils.FilterOutputLines(output, utils.IsValidHTTPURL)
	if output != "" {
		if writeErr := utils.WriteToFile(outputFile, output); writeErr != nil {
			return writeErr
		}
	}
	return err
}

// --- DNS & Brute Force ---

func (t *ToolBox) RunHttpx(ctx context.Context, domainsFile string, outputFile string) error {
	args := []string{
		"-l", domainsFile,
		"-ports", t.httpxPorts(),
		"-threads", strconv.Itoa(t.httpxThreads()),
		"-timeout", strconv.Itoa(t.httpxTimeout()),
		"-tech-detect", "-title", "-status-code", "-content-length", "-web-server", "-json",
		"-o", outputFile,
	}
	if t.Config != nil && t.Config.Httpx.FollowRedirects {
		args = append(args, "-follow-redirects")
	}
	args = t.appendCommon(args, appendOptions{
		uaHeader:      true,
		tlsOpSec:      true,
		tlsOpSecValue: "chrome",
		customHFlag:   "-H",
		cookieFlag:    "-H",
		proxyFlag:     "-http-proxy",
	})
	if rps := t.globalRPS(); rps > 0 {
		args = append(args, "-rl", strconv.Itoa(rps))
	}
	_, err := t.Runner.Run(ctx, ToolHttpx, args, runner.WithTimeout(t.httpxProcessTimeout()))
	return err
}

// RunNaabuList port-scans all hosts from a file (the correct way for recon).

func (t *ToolBox) RunGoSpider(ctx context.Context, inputFile string, outputFile string) error {
	args := []string{"-S", inputFile, "-q", "-c", "10", "-d", "3", "-t", "10", "--include-subs"} // -t = per-request timeout (seconds)
	args = t.appendGoSpiderUA(args)
	args = t.appendCommon(args, appendOptions{
		customHFlag: "-H",
		cookieFlag:  "--cookie",
		proxyFlag:   "-p",
	})
	output, err := t.Runner.Run(ctx, ToolGospider, args,
		runner.WithTimeout(t.goSpiderMaxTimeout()),
		runner.WithStdoutFilterFile(outputFile, utils.IsValidHTTPURL),
	)
	// Fallback for mock runners (tests) that return buffered stdout directly.
	output = utils.FilterOutputLines(output, utils.IsValidHTTPURL)
	if output != "" {
		if writeErr := utils.WriteToFile(outputFile, output); writeErr != nil {
			return writeErr
		}
	}
	return err
}

func (t *ToolBox) RunKatana(ctx context.Context, inputFile string, outputFile string) error {
	args := []string{
		"-list", inputFile,
		"-o", outputFile,
		"-jc",
		"-d", "3",
		"-aff",
		"-kf", "all",
		"-c", "10",
		"-timeout", "15", // seconds per request; extra headroom for proxy pools
	}
	args = t.appendCommon(args, appendOptions{
		uaHeader:    true,
		tlsOpSec:    true,
		customHFlag: "-H",
		cookieFlag:  "-H",
		proxyFlag:   "-proxy",
	})
	if rps := t.globalRPS(); rps > 0 {
		args = append(args, "-rate-limit", strconv.Itoa(rps))
	}
	_, err := t.Runner.Run(ctx, ToolKatana, args, runner.WithTimeout(t.katanaMaxTimeout()))
	return err
}

// RunWaybackurls fetches historical URLs from Wayback Machine
func (t *ToolBox) RunWaybackurls(ctx context.Context, domain string, outputFile string) error {
	args := []string{}
	// waybackurls reads the domain from standard input
	output, err := t.Runner.Run(ctx, ToolWaybackurls, args,
		runner.WithStdin(strings.NewReader(domain+"\n")),
		runner.WithTimeout(t.waybackurlsMaxTimeout()),
		runner.WithStdoutFilterFile(outputFile, utils.IsValidHTTPURL),
	)
	// Fallback for mock runners (tests) that return buffered stdout directly.
	output = utils.FilterOutputLines(output, utils.IsValidHTTPURL)
	if output != "" {
		if writeErr := utils.WriteToFile(outputFile, output); writeErr != nil {
			return writeErr
		}
	}
	return err
}

// RunJsluiceURLs extracts URLs and API routes from a local JavaScript file
// using jsluice's AST-based analysis. Output is JSON lines written to outputFile.

// RunHttpxURLCheck live-checks a list of URLs (not subdomains) and outputs only live URLs.
// Intentionally omits -status-code to prevent format poisoning in downstream text consumers.
func (t *ToolBox) RunHttpxURLCheck(ctx context.Context, urlsFile string, outputFile string) error {
	args := t.buildHttpxURLCheckArgs(urlsFile, outputFile, false)
	_, err := t.Runner.Run(ctx, ToolHttpx, args, runner.WithTimeout(t.httpxProcessTimeout()))
	return err
}

// RunHttpxURLCheckJSON live-checks URLs and writes JSONL results (including status codes,
// titles, content-type, and technologies) to outputFile.
func (t *ToolBox) RunHttpxURLCheckJSON(ctx context.Context, urlsFile string, outputFile string) error {
	args := t.buildHttpxURLCheckArgs(urlsFile, outputFile, true)
	_, err := t.Runner.Run(ctx, ToolHttpx, args, runner.WithTimeout(t.httpxProcessTimeout()))
	return err
}

func (t *ToolBox) buildHttpxURLCheckArgs(urlsFile, outputFile string, jsonOut bool) []string {
	args := []string{
		"-l", urlsFile,
		"-threads", strconv.Itoa(t.httpxThreads()),
		"-timeout", strconv.Itoa(t.httpxTimeout()),
		"-no-fallback",
	}
	if jsonOut {
		args = append(args, "-tech-detect", "-title", "-status-code", "-content-length", "-web-server", "-json")
	}
	args = append(args, "-o", outputFile)
	if t.Config != nil && t.Config.Httpx.FollowRedirects {
		args = append(args, "-follow-redirects")
	}
	args = t.appendCommon(args, appendOptions{
		uaHeader:      true,
		tlsOpSec:      true,
		tlsOpSecValue: "chrome",
		customHFlag:   "-H",
		cookieFlag:    "-H",
		proxyFlag:     "-http-proxy",
	})
	if rps := t.globalRPS(); rps > 0 {
		args = append(args, "-rl", strconv.Itoa(rps))
	}
	return args
}

// RunGithubSubdomains searches GitHub for subdomains

// RunHttpxFingerprint runs HTTPX purely for tech detection, gathering technologies used by live hosts.
func (t *ToolBox) RunHttpxFingerprint(ctx context.Context, inputFile string, outputFile string) error {
	args := []string{
		"-l", inputFile,
		"-threads", strconv.Itoa(t.httpxThreads()),
		"-timeout", strconv.Itoa(t.httpxTimeout()),
		"-tech-detect", "-json",
		"-o", outputFile,
	}
	if t.Config != nil && t.Config.Httpx.FollowRedirects {
		args = append(args, "-follow-redirects")
	}
	args = t.appendCommon(args, appendOptions{
		uaHeader:      true,
		tlsOpSec:      true,
		tlsOpSecValue: "chrome",
		customHFlag:   "-H",
		cookieFlag:    "-H",
		proxyFlag:     "-http-proxy",
	})
	if rps := t.globalRPS(); rps > 0 {
		args = append(args, "-rl", strconv.Itoa(rps))
	}
	_, err := t.Runner.Run(ctx, ToolHttpx, args, runner.WithTimeout(t.httpxFingerprintTimeout()))
	return err
}

// RunNucleiWAF runs Nuclei specifically for WAF detection with a conservative rate limit.
