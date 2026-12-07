package ingest_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/ingest"
	"github.com/vishnu303/argus/pkg/paths"
)

func initIngestTestDB(t *testing.T) (int64, string) {
	t.Helper()
	paths.ResetForTest()
	tmpDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tmpDir)
	if err := paths.Init(); err != nil {
		t.Fatalf("paths.Init: %v", err)
	}
	if err := database.Initialize(filepath.Join(tmpDir, "argus.db")); err != nil {
		t.Fatalf("database.Initialize: %v", err)
	}
	t.Cleanup(func() {
		_ = database.Close()
	})
	sc, err := database.CreateScan("example.com", "wildcard", tmpDir, "{}")
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	return sc.ID, tmpDir
}

func TestParseKatanaJSONL_FormsAndXHR(t *testing.T) {
	scanID, tmpDir := initIngestTestDB(t)
	jsonlPath := filepath.Join(tmpDir, "katana.jsonl")

	content := `{"request":{"method":"POST","endpoint":"https://app.example.com/api/login","body":"user=a","source":"form"}}` + "\n" +
		`{"request":{"method":"GET","endpoint":"https://app.example.com/api/v1/users","source":"xhr"}}` + "\n" +
		`{"request":{"method":"GET","endpoint":"https://thirdparty.org/tracker.js","source":"script"}}` + "\n" +
		`{"request":{"method":"GET","endpoint":"https://app.example.com/about.html"}}` + "\n"
	if err := os.WriteFile(jsonlPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	items, err := ingest.ParseKatanaJSONL(jsonlPath, "example.com")
	if err != nil {
		t.Fatalf("ParseKatanaJSONL: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("expected 3 in-scope endpoints (dropping 1 third-party URL), got %d (%+v)", len(items), items)
	}
	if !items[0].HasBody || items[0].Endpoint.Method != "POST" || items[0].Endpoint.URL != "https://app.example.com/api/login" {
		t.Errorf("unexpected POST body endpoint item[0]: %+v", items[0])
	}
	if items[1].Endpoint.Source != "katana-xhr" {
		t.Errorf("expected katana-xhr source for item[1], got %+v", items[1])
	}

	count, err := ingest.ParseKatanaJSONLFile(scanID, jsonlPath)
	if err != nil {
		t.Fatalf("ParseKatanaJSONLFile: %v", err)
	}
	if count < 2 {
		t.Errorf("expected >= 2 persisted endpoints, got %d", count)
	}
	eps, err := database.GetEndpoints(scanID)
	if err != nil {
		t.Fatalf("GetEndpoints: %v", err)
	}
	if len(eps) < 2 {
		t.Fatalf("expected persisted endpoints in DB, got %d", len(eps))
	}
}

func TestParseUncoverOutput_PersistsExplicitURLs(t *testing.T) {
	scanID, tmpDir := initIngestTestDB(t)
	uncoverPath := filepath.Join(tmpDir, "uncover.json")

	content := `{"host":"portal.example.com","ip":"1.2.3.4","port":8443,"url":"https://portal.example.com:8443/admin","source":"shodan"}` + "\n"
	if err := os.WriteFile(uncoverPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	subs, ports, err := ingest.ParseUncoverOutput(scanID, uncoverPath, "example.com")
	if err != nil {
		t.Fatalf("ParseUncoverOutput: %v", err)
	}
	if subs != 1 || ports != 1 {
		t.Fatalf("expected subs=1 ports=1, got subs=%d ports=%d", subs, ports)
	}

	urls, err := database.GetURLs(scanID)
	if err != nil {
		t.Fatalf("GetURLs: %v", err)
	}
	if len(urls) != 1 || urls[0].URL != "https://portal.example.com:8443/admin" {
		t.Errorf("expected uncover explicit URL in DB, got %+v", urls)
	}
}

func TestParseTlsxOutput_ExtractsSubjectCN(t *testing.T) {
	scanID, tmpDir := initIngestTestDB(t)
	tlsxPath := filepath.Join(tmpDir, "tlsx.json")

	content := `{"host":"edge.example.com","subject_cn":"*.internal.example.com","subject_an":["api.example.com"],"tls_version":"tls13"}` + "\n"
	if err := os.WriteFile(tlsxPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	newSubs, _, err := ingest.ParseTlsxOutput(scanID, tlsxPath, "example.com")
	if err != nil {
		t.Fatalf("ParseTlsxOutput: %v", err)
	}
	if newSubs != 2 {
		t.Fatalf("expected 2 subdomains (subject_cn + san), got %d", newSubs)
	}

	subs, err := database.GetSubdomains(scanID)
	if err != nil {
		t.Fatalf("GetSubdomains: %v", err)
	}
	foundCN := false
	for _, s := range subs {
		if s.Domain == "internal.example.com" {
			foundCN = true
		}
	}
	if !foundCN {
		t.Errorf("expected stripped subject_cn internal.example.com in DB, got %+v", subs)
	}
}

func TestParseHttpxOutput_MarksRedirectInputLiveWithIPs(t *testing.T) {
	scanID, tmpDir := initIngestTestDB(t)
	httpxPath := filepath.Join(tmpDir, "httpx.json")

	if err := database.AddSubdomains(scanID, []string{"old.example.com", "new.example.com"}, "subfinder"); err != nil {
		t.Fatal(err)
	}

	content := `{"input":"old.example.com","url":"https://new.example.com/login","status_code":200,"a":["9.9.9.9"],"tech":["Nginx"]}` + "\n"
	if err := os.WriteFile(httpxPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	count, err := ingest.ParseHttpxOutput(scanID, httpxPath)
	if err != nil {
		t.Fatalf("ParseHttpxOutput: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 httpx record, got %d", count)
	}

	subs, err := database.GetSubdomains(scanID)
	if err != nil {
		t.Fatalf("GetSubdomains: %v", err)
	}
	byDomain := make(map[string]database.Subdomain)
	for _, s := range subs {
		byDomain[s.Domain] = s
	}
	if !byDomain["old.example.com"].IsLive || byDomain["old.example.com"].IPAddress != "9.9.9.9" {
		t.Errorf("expected redirecting input host old.example.com to be marked live with IP, got %+v", byDomain["old.example.com"])
	}
	if !byDomain["new.example.com"].IsLive || byDomain["new.example.com"].IPAddress != "9.9.9.9" {
		t.Errorf("expected landed host new.example.com to be marked live with IP, got %+v", byDomain["new.example.com"])
	}
}
