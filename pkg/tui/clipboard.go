package tui

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// ErrClipboardUnavailable is returned when no local system clipboard utility succeeds.
var ErrClipboardUnavailable = errors.New("no system clipboard tool available")

type clipboardCommand struct {
	name string
	args []string
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func detectWSL(lookupEnv func(string) string) bool {
	if lookupEnv("WSL_DISTRO_NAME") != "" || lookupEnv("WSL_INTEROP") != "" {
		return true
	}
	data, err := os.ReadFile("/proc/version")
	if err != nil {
		return false
	}
	lower := strings.ToLower(string(data))
	return strings.Contains(lower, "microsoft") || strings.Contains(lower, "wsl")
}

func appendUniqueClipboardCmd(dst []clipboardCommand, seen map[string]bool, lookPath func(string) (string, error), name string, args ...string) []clipboardCommand {
	resolved, err := lookPath(name)
	if err != nil || resolved == "" {
		return dst
	}
	key := name + "\x00" + strings.Join(args, "\x00")
	if seen[key] {
		return dst
	}
	seen[key] = true
	return append(dst, clipboardCommand{name: resolved, args: args})
}

func appendWindowsClipboardCmds(dst []clipboardCommand, seen map[string]bool, text string, lookPath func(string) (string, error)) []clipboardCommand {
	const psScript = "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; $v = [Console]::In.ReadToEnd(); if ($null -ne $v) { Set-Clipboard -Value $v }"
	if isASCII(text) {
		dst = appendUniqueClipboardCmd(dst, seen, lookPath, "clip.exe")
		dst = appendUniqueClipboardCmd(dst, seen, lookPath, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", psScript)
		return dst
	}
	// Non-ASCII text must pass via UTF-8 stdin to Set-Clipboard so clip.exe OEM codepages do not mangle it.
	dst = appendUniqueClipboardCmd(dst, seen, lookPath, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", psScript)
	dst = appendUniqueClipboardCmd(dst, seen, lookPath, "clip.exe")
	return dst
}

func clipboardCommandCandidates(goos, text string, lookupEnv func(string) string, lookPath func(string) (string, error), isWSL bool) []clipboardCommand {
	var cmds []clipboardCommand
	seen := make(map[string]bool)

	switch goos {
	case "darwin":
		cmds = appendUniqueClipboardCmd(cmds, seen, lookPath, "pbcopy")
	case "windows":
		cmds = appendWindowsClipboardCmds(cmds, seen, text, lookPath)
	default:
		if isWSL {
			cmds = appendWindowsClipboardCmds(cmds, seen, text, lookPath)
		}
		if lookupEnv("WAYLAND_DISPLAY") != "" {
			cmds = appendUniqueClipboardCmd(cmds, seen, lookPath, "wl-copy")
		}
		if lookupEnv("DISPLAY") != "" {
			cmds = appendUniqueClipboardCmd(cmds, seen, lookPath, "xclip", "-selection", "clipboard")
			cmds = appendUniqueClipboardCmd(cmds, seen, lookPath, "xsel", "--clipboard", "--input")
		}
		if lookupEnv("TERMUX_VERSION") != "" {
			cmds = appendUniqueClipboardCmd(cmds, seen, lookPath, "termux-clipboard-set")
		}
		if lookupEnv("TMUX") != "" {
			cmds = appendUniqueClipboardCmd(cmds, seen, lookPath, "tmux", "load-buffer", "-w", "-")
			cmds = appendUniqueClipboardCmd(cmds, seen, lookPath, "tmux", "load-buffer", "-")
		}
	}

	return cmds
}

// copyToSystemClipboard writes text to the host OS clipboard using the first
// available native utility. Stdout/Stderr remain nil (/dev/null) so forking
// clipboard daemons like xclip and wl-copy do not hang cmd.Run().
func copyToSystemClipboard(ctx context.Context, text string) error {
	if text == "" {
		return nil
	}
	isWSL := runtime.GOOS == "linux" && detectWSL(os.Getenv)
	candidates := clipboardCommandCandidates(runtime.GOOS, text, os.Getenv, exec.LookPath, isWSL)
	if len(candidates) == 0 {
		return ErrClipboardUnavailable
	}

	var lastErr error
	for _, c := range candidates {
		cmd := exec.CommandContext(ctx, c.name, c.args...)
		cmd.Stdin = strings.NewReader(text)
		if err := cmd.Run(); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	if lastErr != nil {
		return lastErr
	}
	return ErrClipboardUnavailable
}
