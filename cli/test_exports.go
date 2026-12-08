package cli

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/scan"
	wf "github.com/vishnu303/argus/pkg/wildcard_flow"
)

// ParseWildcardHeadersForTest parses -H/--header flags on wildcardCmd and resets wildcard flags.
func ParseWildcardHeadersForTest(args []string) ([]string, error) {
	defer resetWildcardFlags()
	customHeaders = nil
	if err := wildcardCmd.Flags().Parse(args); err != nil {
		return nil, err
	}
	return append([]string(nil), customHeaders...), nil
}

// ParseScansResumeHeadersForTest parses -H/--header flags on scansResumeCmd and resets resume flags.
func ParseScansResumeHeadersForTest(args []string) ([]string, error) {
	defer resetResumeFlags()
	resumeHeaders = nil
	if err := scansResumeCmd.Flags().Parse(args); err != nil {
		return nil, err
	}
	return append([]string(nil), resumeHeaders...), nil
}

// ResetWildcardFlagsForTest invokes resetWildcardFlags directly for regression testing.
func ResetWildcardFlagsForTest() {
	resetWildcardFlags()
}

// ResolvePathForTest exposes resolvePath for CLI config/flag helpers testing.
func ResolvePathForTest(flagVal, cfgVal string) string {
	return resolvePath(flagVal, cfgVal)
}

// WildcardFlagValuesForTest snapshots selected wildcard flag variables after reset/parse.
func WildcardFlagValuesForTest() (domain string, skipAmassVal bool, reportVal bool, headers []string) {
	return targetDomain, skipAmass, generateReport, append([]string(nil), customHeaders...)
}

// WriteCorruptConfigForTest writes raw invalid YAML bytes cleanly.
func WriteCorruptConfigForTest(path, raw string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(strings.TrimSpace(raw)+"\n"), 0644)
}

// ConfigPathFlagVar returns the active --config flag value.
func ConfigPathFlagVar() string { return config.GetDefaultConfigPath() }

// BuildResumeWildcardConfigForTest exposes buildResumeWildcardConfig for regression tests.
func BuildResumeWildcardConfigForTest(scanID int64, state *scan.State, rawCfg []byte) wf.RunConfig {
	return buildResumeWildcardConfig(scanID, state, parseResumeOpts(rawCfg))
}
