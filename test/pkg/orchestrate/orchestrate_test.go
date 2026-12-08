package orchestrate_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/orchestrate"
	"github.com/vishnu303/argus/pkg/runner"
)

func TestNewInfra(t *testing.T) {
	// Test NewInfra with nil config
	infraNil := orchestrate.NewInfra("native", false, nil)
	if infraNil.Runner == nil {
		t.Error("expected non-nil runner")
	}
	if infraNil.ToolBox == nil {
		t.Error("expected non-nil ToolBox")
	}
	if infraNil.Notifier != nil {
		t.Error("expected nil notifier since config was nil")
	}

	// Test NewInfra with default config
	cfg := config.DefaultConfig()
	cfg.Notifications.Enabled = true
	infraVal := orchestrate.NewInfra("native", true, cfg)
	if infraVal.Runner == nil {
		t.Error("expected non-nil runner")
	}
	if infraVal.ToolBox == nil {
		t.Error("expected non-nil ToolBox")
	}
	if infraVal.Notifier == nil {
		t.Error("expected non-nil notifier since notification was enabled")
	}

	// Zero MaxRetries must be honored rather than falling back to 1.
	cfgZero := config.DefaultConfig()
	cfgZero.General.MaxRetries = 0
	infraZero := orchestrate.NewInfra("native", false, cfgZero)
	nr, ok := infraZero.Runner.(*runner.NativeRunner)
	if !ok {
		t.Fatalf("expected *runner.NativeRunner, got %T", infraZero.Runner)
	}
	if nr.MaxRetries != 0 {
		t.Errorf("expected MaxRetries=0 honored, got %d", nr.MaxRetries)
	}
}

func TestHandleSignals_Cancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	orchestrate.HandleSignals(ctx, cancel)

	// Simply cancel the context and verify it doesn't hang
	cancel()

	select {
	case <-ctx.Done():
		// OK
	case <-time.After(1 * time.Second):
		t.Error("timed out waiting for context cancel")
	}
}

func TestHandleSignals_Signal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	orchestrate.HandleSignals(ctx, cancel)

	p, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatalf("failed to find own process: %v", err)
	}

	err = p.Signal(os.Interrupt)
	if err != nil {
		t.Fatalf("failed to send interrupt signal: %v", err)
	}

	select {
	case <-ctx.Done():
		// OK
	case <-time.After(2 * time.Second):
		t.Error("timed out waiting for SIGINT/Interrupt to cancel context")
	}
}

func TestNewInfra_ResolvesEnvAPIKeys(t *testing.T) {
	t.Setenv("SHODAN_API_KEY", "shodan_from_env")
	t.Setenv("FOFA_KEY", "fofa_from_env")
	t.Setenv("FOFA_EMAIL", "sec@example.com")

	cfg := config.DefaultConfig()
	infra := orchestrate.NewInfra("native", false, cfg)
	if !infra.ToolBox.HasUncoverKeys() {
		t.Fatal("expected ToolBox.HasUncoverKeys() to be true when env vars provide Uncover keys")
	}
	if infra.ToolBox.APIKeys == nil || infra.ToolBox.APIKeys.Shodan != "shodan_from_env" {
		t.Fatalf("expected resolved Shodan key on ToolBox, got %+v", infra.ToolBox.APIKeys)
	}
	if cfg.APIKeys.Shodan != "" || cfg.APIKeys.Fofa != "" {
		t.Errorf("NewInfra must not mutate cfg.APIKeys in place, got %+v", cfg.APIKeys)
	}
}
