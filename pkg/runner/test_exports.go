package runner

// FormatRedactedCmdStr exposes command log redaction for unit tests.
func FormatRedactedCmdStr(prefix, command string, args []string, options *RunOptions) string {
	return formatRedactedCmdStr(prefix, command, args, options)
}
