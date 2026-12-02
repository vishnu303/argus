package wildcard_flow_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vishnu303/argus/pkg/wildcard_flow"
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
