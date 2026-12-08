package wildcard_flow_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/runner"
	"github.com/vishnu303/argus/pkg/tools"
	"github.com/vishnu303/argus/pkg/wildcard_flow"
)

type techFingerprintRunner struct {
	calls atomic.Int32
}

func (r *techFingerprintRunner) Run(ctx context.Context, cmd string, args []string, opts ...runner.Option) (string, error) {
	r.calls.Add(1)
	return "", nil
}

func TestPassiveWAFDetectionAndFfufThrottling(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.HttpxOut), 0755)
	_ = os.WriteFile(files.HttpxOut, []byte(`{"url":"https://waf.example.com","tech":["Cloudflare"],"webserver":"cloudflare"}`+"\n"), 0644)

	cfg := config.DefaultConfig()
	cfg.RateLimits.GlobalRPS = 80
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com", Cfg: cfg},
		F:         files,
	}
	c.RefreshPassiveWAFMap()

	if c.WAFHosts["waf.example.com"] != "Cloudflare" {
		t.Fatalf("expected Cloudflare in WAFHosts, got %+v", c.WAFHosts)
	}
	if rate := wildcard_flow.FfufRateForHost(c, "https://waf.example.com", 4); rate != 10 {
		t.Errorf("expected WAF host rate capped at 10, got %d", rate)
	}
	if rate := wildcard_flow.FfufRateForHost(c, "https://normal.example.com", 4); rate != 20 {
		t.Errorf("expected non-WAF worker rate 80/4 = 20, got %d", rate)
	}
}

func TestRunTechFingerprinting_ReusesHttpxOut(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.HttpxOut), 0755)
	_ = os.MkdirAll(filepath.Dir(files.HttpxTechOut), 0755)

	_ = os.WriteFile(files.HttpxLiveHosts, []byte("https://app.example.com\n"), 0644)
	_ = os.WriteFile(files.HttpxOut, []byte(`{"url":"https://app.example.com","tech":["Nginx"]}`+"\n"), 0644)

	fr := &techFingerprintRunner{}
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		GoCtx:     context.Background(),
		F:         files,
		Tb:        tools.New(fr),
	}
	wildcard_flow.RunTechFingerprinting(c)

	if fr.calls.Load() != 0 {
		t.Errorf("expected 0 httpx calls when all live hosts are already covered in HttpxOut, got %d", fr.calls.Load())
	}
	techData, _ := os.ReadFile(files.HttpxTechOut)
	if !strings.Contains(string(techData), `"Nginx"`) {
		t.Errorf("expected reused tech JSON in HttpxTechOut, got %q", string(techData))
	}
}

func TestRunTechFingerprinting_FiltersOutOfScopeHttpxOut(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.HttpxOut), 0755)
	_ = os.MkdirAll(filepath.Dir(files.HttpxTechOut), 0755)

	_ = os.WriteFile(files.HttpxLiveHosts, []byte("https://app.example.com\n"), 0644)
	_ = os.WriteFile(files.HttpxOut, []byte(
		`{"url":"https://app.example.com","tech":["Nginx"]}`+"\n"+
			`{"url":"https://evil.org","tech":["Apache"]}`+"\n",
	), 0644)

	fr := &techFingerprintRunner{}
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		GoCtx:     context.Background(),
		F:         files,
		Tb:        tools.New(fr),
	}
	wildcard_flow.RunTechFingerprinting(c)

	techData, _ := os.ReadFile(files.HttpxTechOut)
	if strings.Contains(string(techData), "evil.org") {
		t.Errorf("expected off-scope httpx line filtered from HttpxTechOut, got %q", string(techData))
	}
}

func TestStepFingerprinting_SkipsEmptyLiveHosts(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.HttpxLiveHosts), 0755)
	_ = os.MkdirAll(filepath.Dir(files.HttpxTechOut), 0755)
	_ = os.WriteFile(files.HttpxLiveHosts, []byte(""), 0644)

	fr := &techFingerprintRunner{}
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		GoCtx:     context.Background(),
		F:         files,
		Tb:        tools.New(fr),
	}
	wildcard_flow.StepFingerprinting(c)

	if fr.calls.Load() != 0 {
		t.Errorf("expected 0 tool calls on 0-line HttpxLiveHosts, got %d", fr.calls.Load())
	}
}
