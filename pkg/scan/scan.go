package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// State represents the current state of a scan
type State struct {
	ScanID         int64           `json:"scan_id"`
	Target         string          `json:"target"`
	Type           string          `json:"type"`
	CurrentStep    int             `json:"current_step"`
	TotalSteps     int             `json:"total_steps"`
	CompletedSteps []string        `json:"completed_steps"`
	FailedSteps    []FailedStep    `json:"failed_steps"`
	StartedAt      time.Time       `json:"started_at"`
	LastUpdated    time.Time       `json:"last_updated"`
	Config         json.RawMessage `json:"config"`
	ResultDir      string          `json:"result_dir"`
}

// FailedStep represents a step that failed during scanning
type FailedStep struct {
	Name     string    `json:"name"`
	Error    string    `json:"error"`
	FailedAt time.Time `json:"failed_at"`
	Retries  int       `json:"retries"`
}

// Step represents a workflow step
type Step struct {
	Name        string
	Description string
	Required    bool
	Tool        string
}

// WildcardSteps defines the steps in the wildcard workflow.
// Order matches the 6-phase execution sequence in pkg/wildcard_flow/flow.go:
//
//	Phase 0 (Proxy Setup):       proxy_scraping
//	Phase 1 (Asset Discovery):   passive_enum, active_enum, github_recon, search_engine_recon
//	Phase 2 (Validation):        dns_resolution, dns_bruteforce, port_scanning, http_probing, tls_analysis
//	Phase 3 (Content Discovery): url_discovery, web_crawling, dir_fuzzing,
//	                             js_deep_analysis, param_discovery, url_consolidation
//	Phase 4 (Vuln Scanning):     takeover_detection, vuln_scanning, vuln_scanning_urls, xss_scanning
//	Phase 5 (Fingerprinting):    tech_waf_fingerprinting
var WildcardSteps = []Step{
	// Phase 0 — Proxy Scraping
	{Name: "proxy_scraping", Description: "Proxy Scraping & IP Rotation Setup", Required: false, Tool: "mubeng"},
	// Phase 1 — Asset Discovery
	{Name: "passive_enum", Description: "Passive Subdomain Enumeration", Required: true, Tool: "subfinder,assetfinder,sublist3r"},
	{Name: "active_enum", Description: "Active Subdomain Enumeration", Required: false, Tool: "amass"},
	{Name: "github_recon", Description: "GitHub Subdomain Discovery", Required: false, Tool: "github-subdomains"},
	{Name: "search_engine_recon", Description: "Search Engine Dorking", Required: false, Tool: "uncover"},

	// Phase 2 — Validation & Probing
	{Name: "dns_resolution", Description: "Consolidation & DNS Resolution", Required: true, Tool: "dnsx"},
	{Name: "dns_bruteforce", Description: "DNS Brute-force (ShuffleDNS)", Required: false, Tool: "shuffledns,massdns"},
	{Name: "port_scanning", Description: "Port Scanning", Required: false, Tool: "naabu"},
	{Name: "http_probing", Description: "HTTP Probing", Required: true, Tool: "httpx"},
	{Name: "tls_analysis", Description: "TLS Certificate Analysis", Required: false, Tool: "tlsx"},
	// Phase 3 — Content Discovery
	{Name: "url_discovery", Description: "Historical URL Discovery", Required: false, Tool: "waybackurls,gau"},
	{Name: "web_crawling", Description: "Web Crawling", Required: false, Tool: "katana,gospider"},
	{Name: "dir_fuzzing", Description: "Directory Fuzzing", Required: false, Tool: "ffuf"},
	{Name: "js_deep_analysis", Description: "JavaScript Deep Analysis (jsluice + secrets)", Required: false, Tool: "jsluice"},
	{Name: "param_discovery", Description: "HTTP Parameter Discovery", Required: false, Tool: "x8"},
	{Name: "url_consolidation", Description: "URL Consolidation & Live Check", Required: false, Tool: "httpx"},
	// Phase 4 — Vulnerability Scanning
	{Name: "takeover_detection", Description: "Subdomain Takeover Detection", Required: false, Tool: "nuclei"},
	{Name: "vuln_scanning", Description: "Vulnerability Scanning (Infra)", Required: false, Tool: "nuclei"},
	{Name: "vuln_scanning_urls", Description: "Vulnerability Scanning (URLs)", Required: false, Tool: "nuclei"},
	{Name: "xss_scanning", Description: "XSS Scanning", Required: false, Tool: "dalfox"},
	// Phase 5 — Fingerprinting
	{Name: "tech_waf_fingerprinting", Description: "Technology & WAF Fingerprinting", Required: false, Tool: "httpx,nuclei"},
}

// CompanySteps defines the steps in the company workflow.
var CompanySteps = []Step{
	{Name: "metabigor", Description: "ASN & Network Range Discovery", Required: false, Tool: "metabigor"},
	{Name: "amass_intel", Description: "Root Domain Discovery", Required: false, Tool: "amass"},
	{Name: "cloud_enum", Description: "Cloud Enumeration", Required: false, Tool: "cloud_enum"},
}

// StepsForType returns the step definitions for the given scan type.
func StepsForType(scanType string) []Step {
	switch scanType {
	case "company":
		return CompanySteps
	default:
		return WildcardSteps
	}
}

// Manager handles scan state management
type Manager struct {
	stateDir string
}

// NewManager creates a new scan manager
func NewManager(stateDir string) *Manager {
	return &Manager{stateDir: stateDir}
}

// CreateState creates a new scan state
func (m *Manager) CreateState(scanID int64, target, scanType, resultDir string, totalSteps int, cfg any) (*State, error) {
	configData, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal config: %w", err)
	}

	state := &State{
		ScanID:         scanID,
		Target:         target,
		Type:           scanType,
		CurrentStep:    0,
		TotalSteps:     totalSteps,
		CompletedSteps: []string{},
		FailedSteps:    []FailedStep{},
		StartedAt:      time.Now(),
		LastUpdated:    time.Now(),
		Config:         configData,
		ResultDir:      resultDir,
	}

	if err := m.saveState(state); err != nil {
		return nil, err
	}

	return state, nil
}

// LoadState loads an existing scan state
func (m *Manager) LoadState(scanID int64) (*State, error) {
	path := m.statePath(scanID)

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read state file: %w", err)
	}

	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("failed to parse state: %w", err)
	}

	// Resume compatibility: map old step names to new unified step.
	migrateStepNames(&state)

	return &state, nil
}

// migrateStepNames maps deprecated step names from older scans to their
// current equivalents so resume works across upgrades.
func migrateStepNames(state *State) {
	hasJSAnalysis := false
	hasJSSecretScan := false
	for _, s := range state.CompletedSteps {
		if s == "js_analysis" {
			hasJSAnalysis = true
		} else if s == "js_secret_scan" {
			hasJSSecretScan = true
		}
	}

	// Only mark merged js_deep_analysis complete when both legacy phases completed;
	// if only js_analysis completed, drop it so js_deep_analysis runs secret scanning too.
	jsReplacement := ""
	if hasJSAnalysis && hasJSSecretScan {
		jsReplacement = "js_deep_analysis"
	}

	completedRenames := map[string]string{
		"js_analysis":            jsReplacement,
		"js_secret_scan":         jsReplacement,
		"js_subdomain_discovery": "", // removed step — mark as completed to skip
	}
	for i, s := range state.CompletedSteps {
		if newName, ok := completedRenames[s]; ok {
			state.CompletedSteps[i] = newName
		}
	}
	// Remove empty entries (from deleted or partial legacy steps) and deduplicate
	seen := make(map[string]bool)
	var deduped []string
	for _, s := range state.CompletedSteps {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		deduped = append(deduped, s)
	}
	state.CompletedSteps = deduped

	// Migrate FailedSteps names too and remove any deleted step entries.
	if len(state.FailedSteps) > 0 {
		failedRenames := map[string]string{
			"js_analysis":            "js_deep_analysis",
			"js_secret_scan":         "js_deep_analysis",
			"js_subdomain_discovery": "",
		}
		seenFailed := make(map[string]bool)
		var migratedFailed []FailedStep
		for _, fs := range state.FailedSteps {
			name := fs.Name
			if newName, ok := failedRenames[name]; ok {
				name = newName
			}
			if name == "" || seenFailed[name] {
				continue
			}
			seenFailed[name] = true
			fs.Name = name
			migratedFailed = append(migratedFailed, fs)
		}
		state.FailedSteps = migratedFailed
	}

	// Reconcile CurrentStep and TotalSteps against the current step table so
	// merged/removed legacy steps cannot pin CanResume() permanently true.
	if expected := len(StepsForType(state.Type)); expected > 0 && state.TotalSteps > expected {
		state.TotalSteps = expected
	}
	state.CurrentStep = len(state.CompletedSteps)
}

// UpdateState updates the scan state
func (m *Manager) UpdateState(state *State) error {
	state.LastUpdated = time.Now()
	return m.saveState(state)
}

// MarkStepComplete marks a step as completed
func (m *Manager) MarkStepComplete(state *State, stepName string) error {
	// Clear prior failure records if this step later succeeds or is explicitly skipped.
	if len(state.FailedSteps) > 0 {
		filtered := state.FailedSteps[:0]
		for _, fs := range state.FailedSteps {
			if fs.Name != stepName {
				filtered = append(filtered, fs)
			}
		}
		state.FailedSteps = filtered
	}

	// Avoid double-counting steps (common when resume/skip paths re-mark).
	if state.IsStepCompleted(stepName) {
		return m.UpdateState(state)
	}
	state.CompletedSteps = append(state.CompletedSteps, stepName)
	// Keep CurrentStep aligned to the number of unique completed steps.
	state.CurrentStep = len(state.CompletedSteps)
	return m.UpdateState(state)
}

// MarkStepFailed marks a step as failed
func (m *Manager) MarkStepFailed(state *State, stepName string, err error) error {
	if err == nil {
		return nil
	}
	failedStep := FailedStep{
		Name:     stepName,
		Error:    err.Error(),
		FailedAt: time.Now(),
		Retries:  0,
	}

	// Check if this step already failed (for retry tracking)
	for i, fs := range state.FailedSteps {
		if fs.Name == stepName {
			state.FailedSteps[i].Retries++
			state.FailedSteps[i].Error = err.Error()
			state.FailedSteps[i].FailedAt = time.Now()
			return m.UpdateState(state)
		}
	}

	state.FailedSteps = append(state.FailedSteps, failedStep)
	return m.UpdateState(state)
}

// IsStepCompleted checks if a step has been completed
func (state *State) IsStepCompleted(stepName string) bool {
	for _, s := range state.CompletedSteps {
		if s == stepName {
			return true
		}
	}
	return false
}

// IsStepFailed checks if a step has a recorded failure.
func (state *State) IsStepFailed(stepName string) bool {
	for _, fs := range state.FailedSteps {
		if fs.Name == stepName {
			return true
		}
	}
	return false
}

// GetNextStep returns the next step to execute based on scan type.
func (state *State) GetNextStep() *Step {
	steps := StepsForType(state.Type)
	for _, step := range steps {
		if !state.IsStepCompleted(step.Name) {
			return &step
		}
	}
	return nil
}

// CanResume checks if a scan can be resumed
func (state *State) CanResume() bool {
	return state.CurrentStep < state.TotalSteps
}

// Progress returns the completion percentage
func (state *State) Progress() float64 {
	if state.TotalSteps == 0 {
		return 0
	}
	return float64(len(state.CompletedSteps)) / float64(state.TotalSteps) * 100
}

// saveState saves the state to disk atomically using a temporary file
func (m *Manager) saveState(state *State) error {
	if err := os.MkdirAll(m.stateDir, 0755); err != nil {
		return fmt.Errorf("failed to create state directory: %w", err)
	}

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal state: %w", err)
	}

	path := m.statePath(state.ScanID)
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0644); err != nil {
		return fmt.Errorf("failed to write state: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("failed to finalize state: %w", err)
	}

	return nil
}

// DeleteState removes the state file for a completed scan
func (m *Manager) DeleteState(scanID int64) error {
	path := m.statePath(scanID)
	return os.Remove(path)
}

// statePath returns the path to the state file
func (m *Manager) statePath(scanID int64) string {
	return filepath.Join(m.stateDir, fmt.Sprintf("scan_%d.json", scanID))
}

// ListResumableScans returns scans that can be resumed
func (m *Manager) ListResumableScans() ([]State, error) {
	if _, err := os.Stat(m.stateDir); os.IsNotExist(err) {
		return nil, nil
	}

	entries, err := os.ReadDir(m.stateDir)
	if err != nil {
		return nil, err
	}

	var states []State
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}

		path := filepath.Join(m.stateDir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}

		var state State
		if err := json.Unmarshal(data, &state); err != nil {
			continue
		}
		migrateStepNames(&state)

		if state.CanResume() {
			states = append(states, state)
		}
	}

	return states, nil
}
