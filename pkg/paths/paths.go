// Package paths provides centralised resolution of the Argus home directory
// and common sub-paths. It resolves os.UserHomeDir exactly once and fails
// loudly so that callers never silently operate on "/" or an empty path.
package paths

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// argusHome is resolved once at startup via Init or lazily on first use.
var (
	argusHome string
	initOnce  sync.Once
	initErr   error
)

// Init resolves the Argus home directory. It checks the ARGUS_HOME
// environment variable first; if empty or unset, it defaults to ~/.argus.
// It must be called early in main() or a PersistentPreRun. Subsequent calls are no-ops.
// Returns an error if the home directory cannot be determined.
func Init() error {
	initOnce.Do(func() {
		var candidate string
		if envHome := os.Getenv("ARGUS_HOME"); envHome != "" {
			candidate = filepath.Clean(envHome)
		} else {
			home, err := os.UserHomeDir()
			if err != nil {
				initErr = fmt.Errorf("cannot determine home directory: %w", err)
				return
			}
			candidate = filepath.Join(home, ".argus")
		}

		// Guarantee home directory exists before publishing argusHome
		if err := os.MkdirAll(candidate, 0755); err != nil {
			initErr = fmt.Errorf("cannot create home directory: %w", err)
			return
		}
		argusHome = candidate
	})
	return initErr
}

// ArgusHome returns the resolved ~/.argus directory.
// Panics if Init() was never called or failed — this is intentional because
// all callers previously used `home, _ := os.UserHomeDir()` which silently
// produced broken paths.
func ArgusHome() string {
	if argusHome == "" {
		// Attempt lazy init for callers that didn't go through Init()
		if err := Init(); err != nil {
			panic("paths.ArgusHome called before successful Init(): " + err.Error())
		}
	}
	return argusHome
}

// StateDir returns the scan state directory (~/.argus/state). The caller must ensure this directory exists using os.MkdirAll.
func StateDir() string {
	return filepath.Join(ArgusHome(), "state")
}

// ScansDir returns the default scans output directory (~/.argus/scans). The caller must ensure this directory exists using os.MkdirAll.
func ScansDir() string {
	return filepath.Join(ArgusHome(), "scans")
}

// ReportsDir returns the reports directory (~/.argus/reports). The caller must ensure this directory exists using os.MkdirAll.
func ReportsDir() string {
	return filepath.Join(ArgusHome(), "reports")
}

// DatabasePath returns the default database path (~/.argus/argus.db).
func DatabasePath() string {
	return filepath.Join(ArgusHome(), "argus.db")
}

// ConfigPath returns the default config file path (~/.argus/config.yaml).
func ConfigPath() string {
	return filepath.Join(ArgusHome(), "config.yaml")
}

// LogsDir returns the scan log directory (~/.argus/logs). The caller must ensure this directory exists using os.MkdirAll.
func LogsDir() string {
	return filepath.Join(ArgusHome(), "logs")
}
