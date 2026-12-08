package config_test

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/paths"
)

func TestConfigDefaultsAndSerialization(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tempDir)

	cfg := config.DefaultConfig()
	if cfg == nil {
		t.Fatal("expected DefaultConfig to return non-nil")
	}

	if cfg.General.Mode != "native" {
		t.Errorf("expected default Mode to be native, got %q", cfg.General.Mode)
	}

	configFilePath := filepath.Join(tempDir, "config.yaml")
	err := config.Save(cfg, configFilePath)
	if err != nil {
		t.Fatalf("failed to save config: %v", err)
	}

	loaded, err := config.Load(configFilePath)
	if err != nil {
		t.Fatalf("failed to load config: %v", err)
	}

	if loaded.General.Mode != cfg.General.Mode {
		t.Errorf("loaded config Mode mismatch: got %q, want %q", loaded.General.Mode, cfg.General.Mode)
	}

	// Test LoadOrCreate when file does not exist
	newConfigPath := filepath.Join(tempDir, "subdir", "new_config.yaml")
	createdCfg, err := config.LoadOrCreate(newConfigPath)
	if err != nil {
		t.Fatalf("failed to LoadOrCreate new config: %v", err)
	}
	if createdCfg == nil {
		t.Fatal("expected created config to be non-nil")
	}

	// Test GetAPIKey from config or env
	t.Setenv("SHODAN_API_KEY", "env_shodan_key")

	// 1. Should fetch from env if not set in config
	createdCfg.APIKeys.Shodan = ""
	apiKey := createdCfg.GetAPIKey("shodan")
	if apiKey != "env_shodan_key" {
		t.Errorf("expected API key from env to be env_shodan_key, got %q", apiKey)
	}

	// 2. Should fetch from config if set
	createdCfg.APIKeys.Shodan = "config_shodan_key"
	apiKey = createdCfg.GetAPIKey("shodan")
	if apiKey != "config_shodan_key" {
		t.Errorf("expected API key from config to be config_shodan_key, got %q", apiKey)
	}
}

// TestGetAPIKeyEmailStyle covers F-022 (FOFA dispatch fix) plus the GetAPIKey
// extension that 3.3 calls for: fofa, quake, and zoomeye now return a
// combined "<key>:<email>" when both halves are configured, env fallback is
// applied via the apiKeyEnvMap, and bare *_email names resolve independently.
func TestGetAPIKeyEmailStyle(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tempDir)

	cfg := config.DefaultConfig()
	cfg.APIKeys.Fofa = "fofa_key"
	cfg.APIKeys.FofaEmail = "fofa@example.com"
	cfg.APIKeys.Quake = "quake_key"
	cfg.APIKeys.QuakeEmail = "quake@example.com"
	cfg.APIKeys.ZoomEye = "zoomeye_key"
	cfg.APIKeys.ZoomEyeEmail = "zoomeye@example.com"

	cases := []struct {
		name string
		want string
	}{
		{"fofa", "fofa_key:fofa@example.com"},
		{"fofa_email", "fofa@example.com"},
		{"quake", "quake_key:quake@example.com"},
		{"quake_email", "quake@example.com"},
		{"zoomeye", "zoomeye_key:zoomeye@example.com"},
		{"zoomeye_email", "zoomeye@example.com"},
	}
	for _, tc := range cases {
		if got := cfg.GetAPIKey(tc.name); got != tc.want {
			t.Errorf("GetAPIKey(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}

	// Partial config: only key, no email — must return bare key (not "key:").
	cfg.APIKeys.FofaEmail = ""
	if got := cfg.GetAPIKey("fofa"); got != "fofa_key" {
		t.Errorf("GetAPIKey(%q) partial config = %q, want bare %q (no colon suffix)",
			"fofa", got, "fofa_key")
	}

	// Empty config — env fallback must kick in via apiKeyEnvMap.
	cfg.APIKeys.Fofa = ""
	cfg.APIKeys.FofaEmail = ""
	t.Setenv("FOFA_KEY", "env_fofa_key")
	if got := cfg.GetAPIKey("fofa"); got != "env_fofa_key" {
		t.Errorf("GetAPIKey(%q) env fallback = %q, want %q", "fofa", got, "env_fofa_key")
	}
}

func TestGetDefaultConfigPath(t *testing.T) {
	path := config.GetDefaultConfigPath()
	expected := paths.ConfigPath()
	if path != expected {
		t.Errorf("expected default config path %q, got %q", expected, path)
	}
}

func TestUnknownKeysWarning(t *testing.T) {
	tempDir := t.TempDir()
	configContent := `
general:
  mode: native
nuclie:
  concurrency: 5
`
	configFilePath := filepath.Join(tempDir, "invalid_config.yaml")
	err := os.WriteFile(configFilePath, []byte(configContent), 0644)
	if err != nil {
		t.Fatalf("failed to write invalid config file: %v", err)
	}

	cfg, err := config.Load(configFilePath)
	if err != nil {
		t.Fatalf("expected Load to succeed even with unknown keys, got error: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.General.Mode != "native" {
		t.Errorf("expected General.Mode to be native, got %q", cfg.General.Mode)
	}
}

// TestLoadMatchesDefaultConfig pins the single-source-of-defaults invariant:
// loading a config file that sets nothing must yield exactly DefaultConfig(),
// and sparse files must inherit defaults for every field they omit.
func TestLoadMatchesDefaultConfig(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tempDir)
	paths.ResetForTest()

	// 1. Empty config → identical to DefaultConfig.
	emptyPath := filepath.Join(tempDir, "empty.yaml")
	if err := os.WriteFile(emptyPath, []byte("{}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(emptyPath)
	if err != nil {
		t.Fatalf("Load(empty) error: %v", err)
	}
	want := config.DefaultConfig()
	if !reflect.DeepEqual(loaded, want) {
		t.Errorf("Load(empty) diverged from DefaultConfig()\n got: %+v\nwant: %+v", loaded, want)
	}

	// 2. Sparse config → override wins, everything else inherits defaults.
	sparsePath := filepath.Join(tempDir, "sparse.yaml")
	if err := os.WriteFile(sparsePath, []byte("general:\n  mode: docker\ntools:\n  nuclei:\n    concurrency: 99\n"), 0644); err != nil {
		t.Fatal(err)
	}
	sparse, err := config.Load(sparsePath)
	if err != nil {
		t.Fatalf("Load(sparse) error: %v", err)
	}
	if sparse.General.Mode != "docker" {
		t.Errorf("override lost: mode = %q, want docker", sparse.General.Mode)
	}
	if sparse.Tools.Nuclei.Concurrency != 99 {
		t.Errorf("override lost: nuclei concurrency = %d, want 99", sparse.Tools.Nuclei.Concurrency)
	}
	def := config.DefaultConfig()
	checks := map[string]any{
		"dalfox max_timeout (was missing from old DefaultConfig)": sparse.Tools.Dalfox.MaxTimeout,
		"httpx threads (was missing from old applyDefaults)":      sparse.Tools.Httpx.Threads,
		"subfinder threads": sparse.Tools.Subfinder.Threads,
		"ffuf max_timeout":  sparse.Tools.Ffuf.MaxTimeout,
		"max_retries":       sparse.General.MaxRetries,
	}
	wantVals := map[string]any{
		"dalfox max_timeout (was missing from old DefaultConfig)": def.Tools.Dalfox.MaxTimeout,
		"httpx threads (was missing from old applyDefaults)":      def.Tools.Httpx.Threads,
		"subfinder threads": def.Tools.Subfinder.Threads,
		"ffuf max_timeout":  def.Tools.Ffuf.MaxTimeout,
		"max_retries":       def.General.MaxRetries,
	}
	for name, got := range checks {
		if got != wantVals[name] {
			t.Errorf("%s = %v, want default %v", name, got, wantVals[name])
		}
	}
}

func TestDefaultConfig_DoesNotPersistEnvSecrets(t *testing.T) {
	t.Setenv("ARGUS_HOME", t.TempDir())
	paths.ResetForTest()
	t.Setenv("GITHUB_TOKEN", "ghp_env_only_secret")
	t.Setenv("SHODAN_API_KEY", "shodan_env_only_secret")

	cfg := config.DefaultConfig()
	if cfg.APIKeys.GitHub != "" || cfg.APIKeys.Shodan != "" {
		t.Fatalf("expected DefaultConfig().APIKeys to stay empty, got github=%q shodan=%q",
			cfg.APIKeys.GitHub, cfg.APIKeys.Shodan)
	}
	if got := cfg.GetAPIKey("github"); got != "ghp_env_only_secret" {
		t.Errorf("expected GetAPIKey('github') to fall back to env, got %q", got)
	}
	if got := cfg.GetAPIKey("shodan"); got != "shodan_env_only_secret" {
		t.Errorf("expected GetAPIKey('shodan') to fall back to env, got %q", got)
	}
}

func TestGetAPIKey_CensysAndEmailEnvPairing(t *testing.T) {
	t.Setenv("CENSYS_API_ID", "env_id")
	t.Setenv("CENSYS_API_SECRET", "env_secret")
	t.Setenv("FOFA_KEY", "env_fofa_k")
	t.Setenv("FOFA_EMAIL", "env_fofa_e")
	t.Setenv("QUAKE_KEY", "env_qk")
	t.Setenv("QUAKE_EMAIL", "env_qe")
	t.Setenv("ZOOMEYE_KEY", "env_zk")
	t.Setenv("ZOOMEYE_EMAIL", "env_ze")

	cfg := &config.Config{}
	if got := cfg.GetAPIKey("censys_id"); got != "env_id" {
		t.Errorf("GetAPIKey('censys_id') = %q, want 'env_id'", got)
	}
	if got := cfg.GetAPIKey("censys_secret"); got != "env_secret" {
		t.Errorf("GetAPIKey('censys_secret') = %q, want 'env_secret'", got)
	}
	if got := cfg.GetAPIKey("censys"); got != "env_id:env_secret" {
		t.Errorf("GetAPIKey('censys') env = %q, want 'env_id:env_secret'", got)
	}
	if got := cfg.GetAPIKey("fofa"); got != "env_fofa_k:env_fofa_e" {
		t.Errorf("GetAPIKey('fofa') env = %q, want 'env_fofa_k:env_fofa_e'", got)
	}
	if got := cfg.GetAPIKey("quake"); got != "env_qk:env_qe" {
		t.Errorf("GetAPIKey('quake') env = %q, want 'env_qk:env_qe'", got)
	}
	if got := cfg.GetAPIKey("zoomeye"); got != "env_zk:env_ze" {
		t.Errorf("GetAPIKey('zoomeye') env = %q, want 'env_zk:env_ze'", got)
	}

	// Half-config + half-env must assemble cleanly while config values take precedence.
	cfg.APIKeys.CensysID = "cfg_id"
	if got := cfg.GetAPIKey("censys"); got != "cfg_id:env_secret" {
		t.Errorf("GetAPIKey('censys') mixed = %q, want 'cfg_id:env_secret'", got)
	}
	cfg.APIKeys.Fofa = "cfg_fk"
	if got := cfg.GetAPIKey("fofa"); got != "cfg_fk:env_fofa_e" {
		t.Errorf("GetAPIKey('fofa') mixed = %q, want 'cfg_fk:env_fofa_e'", got)
	}

	// Missing Censys secret must return empty rather than partial id:.
	t.Setenv("CENSYS_API_SECRET", "")
	if got := cfg.GetAPIKey("censys"); got != "" {
		t.Errorf("GetAPIKey('censys') without secret = %q, want ''", got)
	}
}

func TestResolveWordlists_PreservesMissingCustomPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("ARGUS_HOME", home)
	paths.ResetForTest()
	defer paths.ResetForTest()

	subFile := filepath.Join(home, "seclists", "Discovery", "DNS", "subdomains-top1million-5000.txt")
	dirFile := filepath.Join(home, "seclists", "Discovery", "Web-Content", "common.txt")
	if err := os.MkdirAll(filepath.Dir(subFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dirFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subFile, []byte("www\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dirFile, []byte("admin\n"), 0644); err != nil {
		t.Fatal(err)
	}

	missingCustom := filepath.Join(home, "does-not-exist-custom.txt")
	cfgPath := filepath.Join(home, "cfg.yaml")
	yamlContent := "general:\n  wordlists:\n    directories: " + missingCustom + "\n"
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0644); err != nil {
		t.Fatal(err)
	}

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load failed: %v", err)
	}
	if loaded.General.Wordlists.Directories != missingCustom {
		t.Errorf("expected explicit missing wordlist %q preserved, got %q", missingCustom, loaded.General.Wordlists.Directories)
	}
	if loaded.General.Wordlists.Subdomains != subFile {
		t.Errorf("expected empty subdomains wordlist resolved via SecLists %q, got %q", subFile, loaded.General.Wordlists.Subdomains)
	}
}

func TestResolvedAPIKeys_PopulatesEnvWithoutMutatingConfig(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.APIKeys.Shodan = "cfg_shodan"
	t.Setenv("SHODAN_API_KEY", "env_shodan")
	t.Setenv("FOFA_KEY", "env_fofa_key")
	t.Setenv("FOFA_EMAIL", "fofa@example.com")
	t.Setenv("VT_API_KEY", "env_vt_key")

	resolved := cfg.ResolvedAPIKeys()
	if resolved.Shodan != "cfg_shodan" {
		t.Errorf("expected config Shodan key to win over env, got %q", resolved.Shodan)
	}
	if resolved.Fofa != "env_fofa_key" || resolved.FofaEmail != "fofa@example.com" {
		t.Errorf("expected env FOFA credentials populated, got key=%q email=%q", resolved.Fofa, resolved.FofaEmail)
	}
	if resolved.VirusTotal != "env_vt_key" {
		t.Errorf("expected env VT key populated, got %q", resolved.VirusTotal)
	}
	if cfg.APIKeys.Fofa != "" || cfg.APIKeys.FofaEmail != "" || cfg.APIKeys.VirusTotal != "" {
		t.Errorf("ResolvedAPIKeys must not mutate cfg.APIKeys in place, got %+v", cfg.APIKeys)
	}
}
