package wildcard_flow

import (
	"io"
	"os"
	"strings"

	"github.com/vishnu303/argus/utils"
)

// existingFiles returns only those paths that exist on disk.
func existingFiles(paths ...string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if p != "" && utils.FileExists(p) {
			out = append(out, p)
		}
	}
	return out
}

// copyFile copies src to dst using memory-efficient io.Copy.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}

// writeEmptyFile truncates or creates a file so retry paths do not reuse stale output.
func writeEmptyFile(path string) {
	_ = os.WriteFile(path, nil, 0644)
}

func appendLinesToFile(path string, lines []string) {
	if path == "" || len(lines) == 0 {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	for _, line := range lines {
		_, _ = f.WriteString(line + "\n")
	}
}

func removeFileIfExists(path string) {
	if path != "" {
		_ = os.Remove(path)
	}
}

// appendFileLines appends trimmed non-empty lines from srcPath to dstPath,
// ensuring a newline boundary if dstPath is non-empty and lacks a trailing '\n'.
func appendFileLines(srcPath, dstPath string) {
	if srcPath == "" || dstPath == "" {
		return
	}
	in, err := os.Open(srcPath)
	if err != nil {
		return
	}
	defer in.Close()

	needLeadingNewline := fileMissingTrailingNewline(dstPath)

	out, err := os.OpenFile(dstPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer out.Close()

	scanner := utils.NewLargeScanner(in)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			if needLeadingNewline {
				_, _ = out.WriteString("\n")
				needLeadingNewline = false
			}
			_, _ = out.WriteString(line + "\n")
		}
	}
}

func fileMissingTrailingNewline(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return false
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], info.Size()-1); err != nil {
		return false
	}
	return last[0] != '\n'
}
