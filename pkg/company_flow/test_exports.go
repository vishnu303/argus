package company_flow

import "github.com/vishnu303/argus/pkg/flowkit"

// Exported wrappers for testing purposes only.

// CountFindingsForStep exposes the unexported countFindingsForStep to tests.
func CountFindingsForStep(c *Ctx, stepName string) int {
	return countFindingsForStep(c, stepName)
}

// ExecuteStepForTest exposes executeStep for resume-skipping unit tests.
func ExecuteStepForTest(c *Ctx, stepName string, fn flowkit.StepFunc[Ctx]) bool {
	return executeStep(c, stepName, fn)
}
