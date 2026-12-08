package tools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/vishnu303/argus/pkg/runner"
	"github.com/vishnu303/argus/utils"
	"gopkg.in/yaml.v3"
)

func (t *ToolBox) RunSubfinder(ctx context.Context, domain string, outputFile string) error {
	args := []string{
		"-d", domain,
		"-silent",
		"-all",
		"-t", strconv.Itoa(t.subfinderThreads()),
		"-timeout", strconv.Itoa(t.subfinderTimeout()),
		"-o", outputFile,
	}

	var opts []runner.Option
	if t.APIKeys != nil {
		var envVars []string
		if t.APIKeys.VirusTotal != "" {
			envVars = append(envVars, "VT_API_KEY="+t.APIKeys.VirusTotal)
		}
		if t.APIKeys.Chaos != "" {
			envVars = append(envVars, "PDCP_API_KEY="+t.APIKeys.Chaos)
		}
		if t.APIKeys.SecurityTrails != "" {
			envVars = append(envVars, "SECURITYTRAILS_API_KEY="+t.APIKeys.SecurityTrails)
		}
		if t.APIKeys.Shodan != "" {
			envVars = append(envVars, "SHODAN_API_KEY="+t.APIKeys.Shodan)
		}
		if len(envVars) > 0 {
			opts = append(opts, runner.WithEnv(envVars...))
		}

		// subfinder v2 reads provider credentials from -provider-config YAML rather than env vars.
		if pcFile, err := t.writeSubfinderProviderConfig(); err == nil && pcFile != "" {
			defer os.Remove(pcFile)
			args = append(args, "-pc", pcFile)
		}
	}

	opts = append(opts, runner.WithTimeout(t.subfinderMaxTimeout()))
	_, err := t.Runner.Run(ctx, ToolSubfinder, args, opts...)
	return err
}

func (t *ToolBox) collectSubfinderAdditions() map[string]string {
	additions := make(map[string]string)
	for _, entry := range []struct{ key, val string }{
		{"virustotal", t.APIKeys.VirusTotal},
		{"chaos", t.APIKeys.Chaos},
		{"securitytrails", t.APIKeys.SecurityTrails},
		{"shodan", t.APIKeys.Shodan},
		{"github", t.APIKeys.GitHub},
		{"quake", t.APIKeys.Quake},
	} {
		if v := strings.TrimSpace(entry.val); v != "" {
			additions[entry.key] = v
		}
	}
	if id, sec, ok := t.censysCredentials(); ok {
		additions["censys"] = id + ":" + sec
	}
	if k := strings.TrimSpace(t.APIKeys.Fofa); k != "" {
		if em := strings.TrimSpace(t.APIKeys.FofaEmail); em != "" {
			additions["fofa"] = em + ":" + k
		}
	}
	return additions
}

func (t *ToolBox) writeTempSubfinderConfig(encoded []byte) (string, error) {
	f, err := os.CreateTemp(t.ResultDir, ".argus-subfinder-pc-*.yaml")
	if err != nil {
		return "", err
	}
	path := f.Name()
	if err := f.Chmod(0600); err != nil {
		f.Close()
		os.Remove(path)
		return "", err
	}
	if _, err := f.Write(encoded); err != nil {
		f.Close()
		os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}

func (t *ToolBox) writeSubfinderProviderConfig() (string, error) {
	if t.APIKeys == nil {
		return "", nil
	}
	additions := t.collectSubfinderAdditions()
	if len(additions) == 0 {
		return "", nil
	}

	providers := make(map[string][]string)
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		existingPath := filepath.Join(home, ".config", "subfinder", "provider-config.yaml")
		if raw, err := os.ReadFile(existingPath); err == nil {
			_ = yaml.Unmarshal(raw, &providers)
		}
	}

	for provider, val := range additions {
		if !slices.Contains(providers[provider], val) {
			providers[provider] = append(providers[provider], val)
		}
	}

	encoded, err := yaml.Marshal(providers)
	if err != nil {
		return "", err
	}
	return t.writeTempSubfinderConfig(encoded)
}

func (t *ToolBox) RunAssetfinder(ctx context.Context, domain string, outputFile string) error {
	args := []string{"--subs-only", domain}
	keepDomain := func(line string) bool {
		return utils.ValidateDomain(line) == nil
	}
	output, err := t.Runner.Run(ctx, ToolAssetfinder, args,
		runner.WithTimeout(t.assetfinderTimeout()),
		runner.WithStdoutFilterFile(outputFile, keepDomain),
	)
	// Fallback for mock runners (tests) that return buffered stdout directly.
	output = utils.FilterOutputLines(output, keepDomain)
	if output != "" {
		if writeErr := utils.WriteToFile(outputFile, output); writeErr != nil {
			return writeErr
		}
	}
	return err
}

// RunSublist3r runs Sublist3r.
// Note: Sublist3r is a python tool, and the docker image (alpine) doesn't have python.
// Therefore, Sublist3r runs natively only; docker runner will fail due to lack of python in the alpine base.
func (t *ToolBox) RunSublist3r(ctx context.Context, domain string, outputFile string) error {
	args := []string{"-d", domain, "-t", "50", "-o", outputFile}
	_, err := t.Runner.Run(ctx, ToolSublist3r, args, runner.WithTimeout(t.sublist3rMaxTimeout()))
	return err
}

// --- Active Enumeration ---

func (t *ToolBox) RunAmass(ctx context.Context, domain string, outputFile string) error {
	return t.RunAmassWithResolvers(ctx, domain, "", outputFile)
}

// RunAmassWithResolvers runs amass enum, optionally feeding a validated DNS resolvers file.
func (t *ToolBox) RunAmassWithResolvers(ctx context.Context, domain, resolversPath, outputFile string) error {
	args := []string{"enum", "-active", "-alts", "-d", domain, "-o", outputFile}
	if resolversPath != "" && utils.FileExists(resolversPath) {
		args = append(args, "-rf", resolversPath)
	}
	if t.Config != nil && t.Config.Amass.Timeout > 0 {
		args = append(args, "-timeout", strconv.Itoa(t.Config.Amass.Timeout))
	}
	_, err := t.Runner.Run(ctx, ToolAmass, args, runner.WithTimeout(t.amassMaxTimeout()))
	return err
}

// RunAmassIntel runs `amass intel` to discover root domains owned by an org.
// Domain inputs use reverse WHOIS (-whois -d); company/org strings use AS
// description lookup (-org).
func (t *ToolBox) RunAmassIntel(ctx context.Context, org string, outputFile string) error {
	args := []string{"intel"}
	if utils.ValidateDomain(org) == nil {
		args = append(args, "-whois", "-d", org)
	} else {
		args = append(args, "-org", org)
	}
	args = append(args, "-o", outputFile)
	if t.Config != nil && t.Config.Amass.Timeout > 0 {
		args = append(args, "-timeout", strconv.Itoa(t.Config.Amass.Timeout))
	}
	_, err := t.Runner.Run(ctx, ToolAmass, args, runner.WithTimeout(t.amassMaxTimeout()))
	return err
}

// RunDnsx resolves hosts from inputFile. When resolversPath points to an
// existing resolver list it is passed via -r so dnsx honors the scan's
// configured resolvers instead of the system default.
func (t *ToolBox) RunDnsx(ctx context.Context, inputFile string, outputFile string, resolversPath string) error {
	args := []string{
		"-l", inputFile,
		"-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-resp", "-json",
		"-timeout", "3", // seconds per DNS query
		"-retry", "2", // retry failed queries twice before giving up
		"-wt", "5", // wildcard detection threshold
		"-o", outputFile,
	}
	if resolversPath != "" && utils.FileExists(resolversPath) {
		args = append(args, "-r", resolversPath)
	}
	_, err := t.Runner.Run(ctx, ToolDnsx, args, runner.WithTimeout(t.dnsxMaxTimeout()))
	return err
}

// --- Live Probing ---

// RunNaabuList port-scans all hosts from a file (the correct way for recon).
func (t *ToolBox) RunNaabuList(ctx context.Context, inputFile string, outputFile string) error {
	args := []string{
		"-l", inputFile,
		"-rate", strconv.Itoa(t.effectiveRate(t.naabuRate())),
		"-c", strconv.Itoa(t.naabuThreads()),
		"-timeout", "3", // seconds per probe; prevents hanging on filtered ports
		"-exclude-cdn",
		"-o", outputFile,
	}
	// Use explicit port list if configured, otherwise use -top-ports
	if ports := t.naabuPorts(); ports != "" {
		if strings.ToLower(ports) == "top" || strings.ToLower(ports) == "top-100" {
			args = append(args, "-top-ports", "100")
		} else if strings.ToLower(ports) == "top-1000" {
			args = append(args, "-top-ports", "1000")
		} else if strings.ToLower(ports) == "full" || strings.ToLower(ports) == "-" {
			args = append(args, "-p", "-")
		} else {
			args = append(args, "-p", ports)
		}
	} else {
		args = append(args, "-top-ports", strconv.Itoa(t.naabuTopPorts()))
	}
	// naabu only supports socks5 proxies; passing an HTTP proxy (like mubeng's
	// HTTP listener) causes naabu to fail or drop scans.
	if p := t.proxy(); p != "" && strings.HasPrefix(strings.ToLower(p), "socks5") {
		args = append(args, "-proxy", p)
	}
	_, err := t.Runner.Run(ctx, ToolNaabu, args, runner.WithTimeout(t.naabuMaxTimeout()))
	return err
}

// --- Web Crawling & Fuzzing ---

func (t *ToolBox) RunMetabigorNet(ctx context.Context, org string, outputFile string) error {
	args := []string{"net", "--org", "-v", org}
	output, err := t.Runner.Run(ctx, ToolMetabigor, args, runner.WithStdoutFilterFile(outputFile, nil))
	if strings.TrimSpace(output) != "" {
		if writeErr := utils.WriteToFile(outputFile, output); writeErr != nil {
			return writeErr
		}
	}
	return err
}

func (t *ToolBox) RunCloudEnum(ctx context.Context, keyword string, outputFile string) error {
	args := []string{"-k", keyword, "-l", outputFile, "-f", "json"}
	_, err := t.Runner.Run(ctx, ToolCloudEnum, args)
	return err
}

// --- URL Discovery ---

// RunWaybackurls fetches historical URLs from Wayback Machine

// RunGithubSubdomains searches GitHub for subdomains
func (t *ToolBox) RunGithubSubdomains(ctx context.Context, domain string, githubToken string, outputFile string) error {
	if githubToken == "" {
		return fmt.Errorf("github-subdomains requires a GitHub token")
	}
	args := []string{"-d", domain, "-t", githubToken, "-o", outputFile}
	_, err := t.Runner.Run(ctx, ToolGithubSubdomains, args, runner.WithTimeout(githubSubdomainsMaxTimeout))
	return err
}

// --- DNS Brute-force ---

// RunShuffleDNS performs DNS brute-forcing using shuffledns (massdns wrapper).
// It takes a domain, a wordlist for brute-forcing, and an optional resolvers file.
func (t *ToolBox) RunShuffleDNS(ctx context.Context, domain string, wordlist string, resolversFile string, outputFile string) error {
	if wordlist == "" {
		return fmt.Errorf("shuffledns requires a wordlist path")
	}
	args := []string{
		"-d", domain,
		"-w", wordlist,
		"-o", outputFile,
		"-silent",
	}
	if resolversFile != "" {
		args = append(args, "-r", resolversFile)
	}
	// Check for massdns in PATH and use it
	args = append(args, "-mode", "bruteforce")
	_, err := t.Runner.Run(ctx, "shuffledns", args, runner.WithTimeout(t.shufflednsMaxTimeout()))
	return err
}

// --- Subdomain Takeover ---

// RunNucleiTakeovers runs nuclei specifically for subdomain takeovers.

// RunTlsx grabs TLS certificate information from live hosts.
// tlsx v1.2.2 rejects -san/-cn when mixed with other probes, but plain JSON
// output already includes certificate metadata needed for post-processing.
func (t *ToolBox) RunTlsx(ctx context.Context, inputFile string, outputFile string) error {
	args := []string{
		"-l", inputFile,
		"-o", outputFile,
		"-json",
		"-silent",
		"-nc",
		"-duc",
		"-c", "50",
		"-timeout", "5", // seconds per TLS handshake; prevents hanging on blocked hosts
	}
	_, err := t.Runner.Run(ctx, ToolTlsx, args, runner.WithTimeout(t.tlsxMaxTimeout()))
	return err
}

// --- Passive Search Engine Recon ---

// RunUncover queries search engines (Shodan, Censys, Fofa, etc.) for exposed assets.
// 100% passive — no packets sent to the target.
func (t *ToolBox) RunUncover(ctx context.Context, domain string, outputFile string) error {
	return t.RunUncoverQuery(ctx, domain, outputFile)
}

// ErrNoUncoverKeys indicates that no complete Uncover search-engine credentials
// are configured in config.yaml or environment variables.
var ErrNoUncoverKeys = errors.New("no uncover API keys configured — set shodan/censys/fofa/quake/zoomeye keys in config.yaml or env")

// RunUncoverQuery runs uncover with an arbitrary search expression (e.g., domain or ssl:"domain").
func (t *ToolBox) RunUncoverQuery(ctx context.Context, query string, outputFile string) error {
	engines := t.UncoverEngines()
	if len(engines) == 0 {
		return ErrNoUncoverKeys
	}

	args := []string{
		"-q", query,
		"-o", outputFile,
		"-json",
		"-silent",
		"-e", strings.Join(engines, ","),
		"-limit", strconv.Itoa(t.uncoverLimit()),
	}

	var opts []runner.Option
	if t.APIKeys != nil {
		var envVars []string
		if t.APIKeys.Shodan != "" {
			envVars = append(envVars, "SHODAN_API_KEY="+t.APIKeys.Shodan)
		}
		if id, sec, ok := t.censysCredentials(); ok {
			envVars = append(envVars, "CENSYS_API_ID="+id, "CENSYS_API_SECRET="+sec)
		}
		// FOFA classic two-factor auth requires both key + email.
		if t.APIKeys.Fofa != "" && t.APIKeys.FofaEmail != "" {
			envVars = append(envVars, "FOFA_KEY="+t.APIKeys.Fofa, "FOFA_EMAIL="+t.APIKeys.FofaEmail)
		}
		// Quake (360) — email + key pair.
		if t.APIKeys.Quake != "" && t.APIKeys.QuakeEmail != "" {
			envVars = append(envVars, "QUAKE_KEY="+t.APIKeys.Quake, "QUAKE_EMAIL="+t.APIKeys.QuakeEmail)
		}
		// ZoomEye — email + key pair.
		if t.APIKeys.ZoomEye != "" && t.APIKeys.ZoomEyeEmail != "" {
			envVars = append(envVars, "ZOOMEYE_KEY="+t.APIKeys.ZoomEye, "ZOOMEYE_EMAIL="+t.APIKeys.ZoomEyeEmail)
		}
		if len(envVars) > 0 {
			opts = append(opts, runner.WithEnv(envVars...))
		}
	}

	opts = append(opts, runner.WithTimeout(t.uncoverTimeout()))
	_, err := t.Runner.Run(ctx, ToolUncover, args, opts...)
	return err
}

func (t *ToolBox) censysCredentials() (string, string, bool) {
	if t.APIKeys == nil {
		return "", "", false
	}
	if t.APIKeys.CensysID != "" && t.APIKeys.CensysSecret != "" {
		return t.APIKeys.CensysID, t.APIKeys.CensysSecret, true
	}
	if t.APIKeys.Censys != "" {
		parts := strings.SplitN(t.APIKeys.Censys, ":", 2)
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			return parts[0], parts[1], true
		}
	}
	return "", "", false
}

// UncoverEngines returns only the Uncover engines for which complete API
// credentials are available. Returns nil when no keys are configured.
func (t *ToolBox) UncoverEngines() []string {
	if t == nil || t.APIKeys == nil {
		return nil
	}
	var engines []string
	if t.APIKeys.Shodan != "" {
		engines = append(engines, "shodan")
	}
	if _, _, ok := t.censysCredentials(); ok {
		engines = append(engines, "censys")
	}
	// FOFA classic needs both key and email; anything less is treated as unconfigured.
	if t.APIKeys.Fofa != "" && t.APIKeys.FofaEmail != "" {
		engines = append(engines, "fofa")
	}
	// Quake (360) needs both key and email.
	if t.APIKeys.Quake != "" && t.APIKeys.QuakeEmail != "" {
		engines = append(engines, "quake")
	}
	// ZoomEye needs both key and email.
	if t.APIKeys.ZoomEye != "" && t.APIKeys.ZoomEyeEmail != "" {
		engines = append(engines, "zoomeye")
	}
	return engines
}

// HasUncoverKeys reports whether at least one Uncover engine has usable credentials.
func (t *ToolBox) HasUncoverKeys() bool {
	return len(t.UncoverEngines()) > 0
}

// --- Fingerprinting & WAF ---

// RunHttpxFingerprint runs HTTPX purely for tech detection, gathering technologies used by live hosts.
