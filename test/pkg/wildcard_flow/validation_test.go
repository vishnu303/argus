package wildcard_flow_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/tools"
	"github.com/vishnu303/argus/pkg/wildcard_flow"
	"github.com/vishnu303/argus/test/pkg/runner/runnerfaketest"
)

func TestPrepareNaabuInputAndExpandIPs(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	if err := os.MkdirAll(filepath.Dir(files.DnsxOut), 0755); err != nil {
		t.Fatal(err)
	}

	// ConsolidatedSubs has an unresolved host ("dead.example.com") that should NOT be scanned.
	if err := os.WriteFile(files.ConsolidatedSubs, []byte("a.example.com\nb.example.com\ndead.example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// a and b resolve to the same IP 1.2.3.4; naabu should receive 1.2.3.4 once.
	dnsxJSON := `{"host":"a.example.com","a":["1.2.3.4"]}` + "\n" +
		`{"host":"b.example.com","a":["1.2.3.4"]}` + "\n"
	if err := os.WriteFile(files.DnsxOut, []byte(dnsxJSON), 0644); err != nil {
		t.Fatal(err)
	}

	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		F:         files,
	}

	inPath, ipToHosts, count := wildcard_flow.PrepareNaabuInput(c)
	if inPath != files.NaabuInput {
		t.Fatalf("expected naabu input %q, got %q", files.NaabuInput, inPath)
	}
	if count != 1 {
		t.Fatalf("expected 1 unique IP target, got %d", count)
	}
	inBytes, _ := os.ReadFile(inPath)
	if strings.TrimSpace(string(inBytes)) != "1.2.3.4" {
		t.Fatalf("expected naabu_input.txt to contain 1.2.3.4, got %q", string(inBytes))
	}

	// Simulate naabu output on IP:port and verify expansion back to virtual hosts.
	if err := os.WriteFile(files.NaabuOut, []byte("1.2.3.4:8080\n"), 0644); err != nil {
		t.Fatal(err)
	}
	wildcard_flow.ExpandNaabuIPsToHosts(files.NaabuOut, ipToHosts)

	expanded, _ := os.ReadFile(files.NaabuOut)
	got := strings.TrimSpace(string(expanded))
	if !strings.Contains(got, "a.example.com:8080") || !strings.Contains(got, "b.example.com:8080") {
		t.Errorf("expected expanded host:port entries, got %q", got)
	}
	if strings.Contains(got, "1.2.3.4:8080") {
		t.Errorf("expected IP:port to be replaced with host:port mappings, got %q", got)
	}
}

func TestPrepareHttpxInput_OnlyResolvedPlusNaabu(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	if err := os.MkdirAll(filepath.Dir(files.HttpxInput), 0755); err != nil {
		t.Fatal(err)
	}

	_ = os.WriteFile(files.ConsolidatedSubs, []byte("live.example.com\ndead.example.com\n"), 0644)
	_ = os.WriteFile(files.DnsxOut, []byte(`{"host":"live.example.com","a":["1.2.3.4"]}`+"\n"), 0644)
	_ = os.WriteFile(files.ShufflednsOut, []byte("brute.example.com\n"), 0644)
	_ = os.WriteFile(files.NaabuOut, []byte("live.example.com:8443\n"), 0644)

	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		F:         files,
	}
	if err := wildcard_flow.PrepareHttpxInput(c); err != nil {
		t.Fatalf("PrepareHttpxInput: %v", err)
	}

	data, _ := os.ReadFile(files.HttpxInput)
	got := string(data)
	for _, want := range []string{"live.example.com", "brute.example.com", "live.example.com:8443"} {
		if !strings.Contains(got, want) {
			t.Errorf("expected %q in httpx_input.txt, got %q", want, got)
		}
	}
	if strings.Contains(got, "dead.example.com") {
		t.Errorf("unresolved dead.example.com should not be probed by httpx: %q", got)
	}
}

func TestBuildDNSPermutations(t *testing.T) {
	existing := []string{"example.com", "app1.example.com", "dev-app1.example.com"}
	perms := wildcard_flow.BuildDNSPermutations(existing, "example.com", 500)
	if len(perms) == 0 {
		t.Fatal("expected non-empty DNS permutations")
	}
	if slices.Contains(perms, "dev-app1.example.com") {
		t.Errorf("did not expect already-known subdomain dev-app1.example.com in permutations: %v", perms)
	}
	if !slices.Contains(perms, "app2.example.com") {
		t.Errorf("expected numeric neighbor app2.example.com in permutations, got %v", perms)
	}
}

func TestHarvestHttpxFQDNsAndPrepareTlsxInput(t *testing.T) {
	tmpDir := t.TempDir()
	files := wildcard_flow.NewFiles(tmpDir)
	_ = os.MkdirAll(filepath.Dir(files.HttpxOut), 0755)
	_ = os.MkdirAll(filepath.Dir(files.ConsolidatedSubs), 0755)
	_ = os.MkdirAll(filepath.Dir(files.NaabuOut), 0755)

	_ = os.WriteFile(files.ConsolidatedSubs, []byte("app.example.com\n"), 0644)
	_ = os.WriteFile(files.HttpxLiveHosts, []byte("https://app.example.com:8443\n"), 0644)
	_ = os.WriteFile(files.NaabuOut, []byte("app.example.com:9443\napp.example.com:80\n"), 0644)
	_ = os.WriteFile(files.HttpxOut, []byte(`{"url":"https://app.example.com","efqdn":["csp.example.com"],"header":{"Content-Security-Policy":"default-src https://auth.example.com"}}`+"\n"), 0644)

	cfg := config.DefaultConfig()
	tb := tools.New(&runnerfaketest.DummyRunner{}, &cfg.Tools)
	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{
			Domain: "example.com",
			Cfg:    cfg,
		},
		GoCtx: context.Background(),
		Tb:    tb,
		F:     files,
	}

	tlsxIn := wildcard_flow.PrepareTlsxInput(c)
	tlsxTargets := readLines(t, tlsxIn)
	if !slices.Contains(tlsxTargets, "app.example.com:8443") || !slices.Contains(tlsxTargets, "app.example.com:9443") {
		t.Errorf("expected live host:port and TLS naabu port in tlsx input, got %v", tlsxTargets)
	}

	wildcard_flow.HarvestHttpxFQDNsAndHeaders(c)
	subs := readLines(t, files.ConsolidatedSubs)
	if !slices.Contains(subs, "csp.example.com") || !slices.Contains(subs, "auth.example.com") {
		t.Errorf("expected efqdn/CSP subdomains merged into ConsolidatedSubs, got %v", subs)
	}
}
