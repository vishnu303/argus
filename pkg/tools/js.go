package tools

import (
	"context"
	"strings"

	"github.com/vishnu303/argus/pkg/runner"
	"github.com/vishnu303/argus/utils"
)

// RunJsluiceURLs extracts URLs and API routes from a local JavaScript file
// using jsluice's AST-based analysis. Output is JSON lines written to outputFile.
func (t *ToolBox) RunJsluiceURLs(ctx context.Context, jsFile string, outputFile string) error {
	args := []string{"urls", jsFile}
	keepJSON := func(line string) bool {
		return strings.HasPrefix(strings.TrimSpace(line), "{")
	}
	output, err := t.Runner.Run(ctx, ToolJsluice, args,
		runner.WithNoRetry(),
		runner.WithStdoutFilterFile(outputFile, keepJSON),
	)
	// Fallback for mock runners (tests) that return buffered stdout directly.
	output = utils.FilterOutputLines(output, keepJSON)
	if output != "" {
		if writeErr := utils.WriteToFile(outputFile, output); writeErr != nil {
			return writeErr
		}
	}
	return err
}

// RunJsluiceSecrets extracts secrets and API keys from a local JavaScript file
// using jsluice's AST-based secrets analyzer. Output is JSON lines written to outputFile.
func (t *ToolBox) RunJsluiceSecrets(ctx context.Context, jsFile string, outputFile string) error {
	args := []string{"secrets", jsFile}
	keepJSON := func(line string) bool {
		return strings.HasPrefix(strings.TrimSpace(line), "{")
	}
	output, err := t.Runner.Run(ctx, ToolJsluice, args,
		runner.WithNoRetry(),
		runner.WithStdoutFilterFile(outputFile, keepJSON),
	)
	output = utils.FilterOutputLines(output, keepJSON)
	if output != "" {
		if writeErr := utils.WriteToFile(outputFile, output); writeErr != nil {
			return writeErr
		}
	}
	return err
}

// RunX8WithWordlist discovers hidden HTTP parameters using x8 and the given wordlist.
