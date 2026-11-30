package cli

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"github.com/vishnu303/chaathan/pkg/logger"
	"github.com/vishnu303/chaathan/utils"
)

// parseScanIDArg parses the scan ID string, logs any error, and returns the parsed ID and success status.
func parseScanIDArg(arg string) (int64, bool) {
	id, err := utils.ParseScanID(arg)
	if err != nil {
		logger.Error("%v", err)
		return 0, false
	}
	return id, true
}

// parseDaysArg parses the days string, logs any error, and returns the parsed days and success status.
func parseDaysArg(arg string) (int, bool) {
	days, err := utils.ParseDays(arg)
	if err != nil {
		logger.Error("%v", err)
		return 0, false
	}
	return days, true
}

// withOutputWriter opens filePath (creating parent directories if needed) or passes os.Stdout
// directly into fn, flushing and closing buffered file writes cleanly.
func withOutputWriter(filePath string, fn func(io.Writer) error) error {
	if filePath == "" {
		return fn(os.Stdout)
	}
	if dir := filepath.Dir(filePath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	f, err := os.Create(filePath)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(f, 32*1024)
	runErr := fn(bw)
	flushErr := bw.Flush()
	closeErr := f.Close()
	if runErr != nil {
		return runErr
	}
	if flushErr != nil {
		return flushErr
	}
	if closeErr != nil {
		return closeErr
	}
	logger.Success("Results saved to: %s", filePath)
	return nil
}

// streamJSONArray writes elements streamed from streamFn as an indented JSON array
// without materializing the full result set in memory.
func streamJSONArray(out io.Writer, streamFn func(emit func(any) error) error) error {
	bw := bufio.NewWriterSize(out, 32*1024)
	if _, err := bw.WriteString("[\n"); err != nil {
		return err
	}
	first := true
	err := streamFn(func(item any) error {
		b, err := json.MarshalIndent(item, "  ", "  ")
		if err != nil {
			return err
		}
		if !first {
			if _, err := bw.WriteString(",\n"); err != nil {
				return err
			}
		}
		first = false
		if _, err := bw.WriteString("  "); err != nil {
			return err
		}
		if _, err := bw.Write(b); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !first {
		if _, err := bw.WriteString("\n"); err != nil {
			return err
		}
	}
	if _, err := bw.WriteString("]\n"); err != nil {
		return err
	}
	return bw.Flush()
}

// overrideConfigOverrides applies CLI-specific overrides to the global configuration.
func overrideConfigOverrides(proxy string, rateLimit int) {
	if Cfg == nil {
		return
	}
	if proxy != "" {
		Cfg.General.Proxy = proxy
	}
	if rateLimit > 0 {
		Cfg.RateLimits.GlobalRPS = rateLimit
	}
}

// resolvePath retrieves the resolved path from flag value or config fallback.
func resolvePath(flagVal, configVal string) string {
	if flagVal != "" {
		return flagVal
	}
	if Cfg != nil {
		return configVal
	}
	return ""
}
