package company_flow_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/vishnu303/argus/pkg/company_flow"
	"github.com/vishnu303/argus/pkg/flowkit"
	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/scan"
)

func TestCountFindingsForStep(t *testing.T) {
	tempDir := t.TempDir()

	c := &company_flow.Ctx{
		ResultDir: tempDir,
	}

	// 1. Test metabigor (reads asn_ranges.txt)
	asnFile := filepath.Join(tempDir, "asn_ranges.txt")
	err := os.WriteFile(asnFile, []byte("1.1.1.1/24\n2.2.2.2/24\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}

	count := company_flow.CountFindingsForStep(c, "metabigor")
	if count != 2 {
		t.Errorf("expected 2 findings, got %d", count)
	}

	// 2. Test amass_intel (reads root_domains.txt)
	domainsFile := filepath.Join(tempDir, "root_domains.txt")
	err = os.WriteFile(domainsFile, []byte("target.com\nsub.target.com\n\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}

	count = company_flow.CountFindingsForStep(c, "amass_intel")
	if count != 2 { // non-empty lines
		t.Errorf("expected 2 findings, got %d", count)
	}
}

func TestCompanyFlowResumeSkipsCompletedStep(t *testing.T) {
	paths.ResetForTest()
	tempDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tempDir)
	_ = paths.Init()

	stateMgr := scan.NewManager(paths.StateDir())
	state, err := stateMgr.CreateState(99, "Acme Corp", "company", tempDir, len(scan.CompanySteps), nil)
	if err != nil {
		t.Fatalf("CreateState: %v", err)
	}
	if err := stateMgr.MarkStepComplete(state, "metabigor"); err != nil {
		t.Fatalf("MarkStepComplete: %v", err)
	}

	c := &company_flow.Ctx{
		Company:  "Acme Corp",
		GoCtx:    context.Background(),
		StateMgr: stateMgr,
		State:    state,
	}

	// Completed step must be skipped without invoking fn.
	cancelled := company_flow.ExecuteStepForTest(c, "metabigor", func(*company_flow.Ctx) flowkit.StepResult {
		t.Fatal("completed company step 'metabigor' should have been skipped on resume")
		return flowkit.StepResult{}
	})
	if cancelled {
		t.Fatal("unexpected cancellation on skipped step")
	}

	// Next uncompleted step must still run and transition to completed.
	ran := false
	cancelled = company_flow.ExecuteStepForTest(c, "amass_intel", func(ctx *company_flow.Ctx) flowkit.StepResult {
		ran = true
		ctx.Completed++
		ctx.Total++
		return flowkit.StepResult{}
	})
	if cancelled || !ran {
		t.Fatalf("expected amass_intel to run (ran=%v cancelled=%v)", ran, cancelled)
	}
	if !state.IsStepCompleted("amass_intel") {
		t.Error("expected amass_intel to be marked completed after execution")
	}
}

func TestCompanyFlowRepeatedFailureIncrementsRetries(t *testing.T) {
	paths.ResetForTest()
	tempDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tempDir)
	_ = paths.Init()

	stateMgr := scan.NewManager(paths.StateDir())
	state, err := stateMgr.CreateState(100, "Acme Corp", "company", tempDir, len(scan.CompanySteps), nil)
	if err != nil {
		t.Fatalf("CreateState: %v", err)
	}

	c := &company_flow.Ctx{
		Company:  "Acme Corp",
		GoCtx:    context.Background(),
		StateMgr: stateMgr,
		State:    state,
	}

	failFn := func(msg string) func(*company_flow.Ctx) flowkit.StepResult {
		return func(ctx *company_flow.Ctx) flowkit.StepResult {
			return flowkit.StepResult{Err: errors.New(msg)}
		}
	}

	_ = company_flow.ExecuteStepForTest(c, "metabigor", failFn("first failure"))
	_ = company_flow.ExecuteStepForTest(c, "metabigor", failFn("second failure"))

	if len(state.FailedSteps) != 1 {
		t.Fatalf("expected 1 failed step record, got %d", len(state.FailedSteps))
	}
	if state.FailedSteps[0].Retries != 1 {
		t.Errorf("expected Retries=1 after second failure, got %d", state.FailedSteps[0].Retries)
	}
	if state.FailedSteps[0].Error != "second failure" {
		t.Errorf("expected updated error 'second failure', got %q", state.FailedSteps[0].Error)
	}
}

func TestDiscoverRootDomains(t *testing.T) {
	dir := t.TempDir()
	content := "API.Example.com.\nnot-a-domain\napi.example.com\nsub.example.org\n"
	if err := os.WriteFile(filepath.Join(dir, "root_domains.txt"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	got := company_flow.DiscoverRootDomains(dir)
	want := []string{"api.example.com", "sub.example.org"}
	if len(got) != len(want) {
		t.Fatalf("DiscoverRootDomains() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("domain[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}
