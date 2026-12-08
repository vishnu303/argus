package runner

// FormatRedactedCmdStr exposes command log redaction for unit tests.
func FormatRedactedCmdStr(prefix, command string, args []string, options *RunOptions) string {
	return formatRedactedCmdStr(prefix, command, args, options)
}

// TranslatePathsForDocker exposes Docker argument/mount translation for unit tests.
func TranslatePathsForDocker(args []string, hostDir string) ([]string, []string) {
	return translatePathsForDocker(args, hostDir)
}
