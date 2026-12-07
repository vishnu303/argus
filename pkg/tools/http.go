package tools

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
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
		"-tech-detect", "-title", "-status-code", "-content-length", "-web-server",
		"-efqdn", "-include-chain", "-irh", "-json",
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
	conc := 10
	if rps := t.globalRPS(); rps > 0 && rps < conc {
		conc = rps
	}
	args := []string{
		"-S", inputFile,
		"-q",
		"-t", "5",
		"-c", strconv.Itoa(conc),
		"-d", "3",
		"-m", "15", // per-request timeout in seconds (-t is site threads)
		"--sitemap", "-a", "-r", "--subs", "--include-subs",
	}
	if rps := t.globalRPS(); rps == 1 {
		args = append(args, "-k", "1")
	}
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
	rawJSONL := outputFile + ".jsonl"
	args := []string{
		"-list", inputFile,
		"-o", rawJSONL,
		"-jc",
		"-d", "4",
		"-aff",
		"-fx",
		"-xhr",
		"-pc",
		"-fsu",
		"-kf", "all",
		"-c", "10",
		"-timeout", "15", // seconds per request; extra headroom for proxy pools
		"-jsonl",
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
	// Always salvage any partial JSONL endpoints into plain URLs in outputFile so
	// downstream consumers keep reading clean URL lines while rawJSONL retains form/XHR details.
	if extractErr := extractKatanaURLsFile(rawJSONL, outputFile); extractErr != nil && err == nil {
		return extractErr
	}
	return err
}

func extractKatanaURLsFile(rawJSONL, plainOut string) error {
	info, err := os.Stat(rawJSONL)
	if err != nil || info.Size() == 0 {
		return nil
	}
	in, err := os.Open(rawJSONL)
	if err != nil {
		return err
	}
	defer in.Close()

	seen := make(map[string]struct{})
	var urls []string
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var u string
		if strings.HasPrefix(line, "{") {
			var rec struct {
				URL     string `json:"url"`
				Request struct {
					Endpoint string `json:"endpoint"`
					URL      string `json:"url"`
				} `json:"request"`
			}
			if json.Unmarshal([]byte(line), &rec) == nil {
				u = rec.Request.Endpoint
				if u == "" {
					u = rec.Request.URL
				}
				if u == "" {
					u = rec.URL
				}
			}
		} else if utils.IsValidHTTPURL(line) {
			u = line
		}
		u = strings.TrimSpace(u)
		if u == "" || !utils.IsValidHTTPURL(u) {
			continue
		}
		if _, ok := seen[u]; !ok {
			seen[u] = struct{}{}
			urls = append(urls, u)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if len(urls) == 0 {
		return nil
	}
	return utils.WriteLines(plainOut, urls)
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
