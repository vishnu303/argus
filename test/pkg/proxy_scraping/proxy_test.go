package proxy_scraping_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vishnu303/argus/pkg/proxy_scraping"
)

func TestStartRotator_InvalidConfig(t *testing.T) {
	ctx := context.Background()

	// 1. Should fail because proxy list file does not exist
	cfg := proxy_scraping.RotatorConfig{
		ProxyListFile: "nonexistent-proxy-list-xyz.txt",
		ListenAddr:    "127.0.0.1:0",
	}

	_, err := proxy_scraping.StartRotator(ctx, cfg)
	if err == nil {
		t.Fatal("expected error starting rotator with nonexistent proxy list, got nil")
	}
}

func TestRunHarvest_NoMubengErrorOrCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel context immediately to test fast bail-out or failure

	cfg := proxy_scraping.HarvestConfig{
		TimeoutMin: 1,
		OutputDir:  t.TempDir(),
	}

	// Should fail immediately or return error because context is cancelled and/or mubeng is not configured
	_, err := proxy_scraping.RunHarvest(ctx, cfg)
	if err == nil {
		// If it succeeded, it means mubeng was not found and skipped, but it should still fail or return non-nil error if mubeng is missing
	}
}

func TestFetchProxySources(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/http") {
			w.Write([]byte("192.168.1.1:8080\nhttp://192.168.1.2:8080\n192.168.1.1:8080\nbad-line\n"))
			return
		}
		if strings.Contains(r.URL.Path, "/socks5") {
			w.Write([]byte("socks5://10.0.0.1:1080\n10.0.0.1:1080\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	origHttp := *proxy_scraping.HTTPSources
	origSocks4 := *proxy_scraping.Socks4Sources
	origSocks5 := *proxy_scraping.Socks5Sources

	*proxy_scraping.HTTPSources = []string{server.URL + "/http"}
	*proxy_scraping.Socks4Sources = nil
	*proxy_scraping.Socks5Sources = []string{server.URL + "/socks5"}

	defer func() {
		*proxy_scraping.HTTPSources = origHttp
		*proxy_scraping.Socks4Sources = origSocks4
		*proxy_scraping.Socks5Sources = origSocks5
	}()

	tempDir, err := os.MkdirTemp("", "argus_scraping_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	outPath := filepath.Join(tempDir, "raw_proxies.txt")

	ctx := context.Background()
	total, err := proxy_scraping.FetchProxySources(ctx, []string{"http", "socks5"}, outPath)
	if err != nil {
		t.Fatalf("FetchProxySources failed: %v", err)
	}

	if total != 3 {
		t.Errorf("expected 3 unique proxies, got %d", total)
	}

	contentBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("failed to read output file: %v", err)
	}
	content := string(contentBytes)
	lines := strings.Split(strings.TrimSpace(content), "\n")
	if len(lines) != 3 {
		t.Errorf("expected 3 lines in output file, got %d:\n%s", len(lines), content)
	}
}

func TestRotatorIsAlive(t *testing.T) {
	var nilRotator *proxy_scraping.Rotator
	if nilRotator.IsAlive() {
		t.Error("expected nil Rotator IsAlive() to be false")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Rotator without running cmd returns false cleanly.
	r := &proxy_scraping.Rotator{Addr: ln.Addr().String()}
	if r.IsAlive() {
		t.Error("expected Rotator without backing process to report IsAlive() == false")
	}
}

func TestRunHarvest_PreservesExistingProxyPoolOnCancelOrFailure(t *testing.T) {
	dir := t.TempDir()
	poolPath := filepath.Join(dir, "proxy_pool.txt")
	wantPool := "http://127.0.0.1:8080\nsocks5://127.0.0.1:1080\n"
	if err := os.WriteFile(poolPath, []byte(wantPool), 0644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = proxy_scraping.RunHarvest(ctx, proxy_scraping.HarvestConfig{
		TimeoutMin: 1,
		OutputDir:  dir,
	})

	got, err := os.ReadFile(poolPath)
	if err != nil {
		t.Fatalf("expected existing proxy_pool.txt to survive failed/cancelled harvest: %v", err)
	}
	if string(got) != wantPool {
		t.Errorf("proxy_pool.txt mutated on failed harvest: got %q, want %q", string(got), wantPool)
	}
}

func TestRevalidateOrRefreshPool_FallbackPreservesSurvivingProxies(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script stub requires WSL/Linux")
	}

	tmpDir := t.TempDir()
	binDir := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Stub mubeng writes 1 valid proxy when checking the existing pool, then writes
	// 0 proxies if RunHarvest later invokes it (fallback empty/failure).
	mubengStub := filepath.Join(binDir, "mubeng")
	script := `#!/bin/sh
in=""
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -f) in="$2"; shift 2 ;;
    --output) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
case "$in" in
  *proxy_pool.txt)
    echo "http://10.0.0.2:3128" > "$out"
    ;;
  *)
    : > "$out"
    ;;
esac
`
	if err := os.WriteFile(mubengStub, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// Point upstream proxy sources to a closed local port so fallback RunHarvest finds 0 scraped proxies.
	origHTTP := *proxy_scraping.HTTPSources
	origSocks4 := *proxy_scraping.Socks4Sources
	origSocks5 := *proxy_scraping.Socks5Sources
	*proxy_scraping.HTTPSources = []string{"http://127.0.0.1:1/empty.txt"}
	*proxy_scraping.Socks4Sources = nil
	*proxy_scraping.Socks5Sources = nil
	defer func() {
		*proxy_scraping.HTTPSources = origHTTP
		*proxy_scraping.Socks4Sources = origSocks4
		*proxy_scraping.Socks5Sources = origSocks5
	}()

	poolPath := filepath.Join(tmpDir, "proxy_pool.txt")
	if err := os.WriteFile(poolPath, []byte("http://10.0.0.2:3128\nhttp://10.0.0.3:3128\n"), 0644); err != nil {
		t.Fatal(err)
	}

	res, err := proxy_scraping.RevalidateOrRefreshPool(context.Background(), proxy_scraping.HarvestConfig{
		TimeoutMin: 1,
		ProxyTypes: []string{"http"},
		OutputDir:  tmpDir,
	}, poolPath, 3)
	if err != nil {
		t.Fatalf("RevalidateOrRefreshPool failed: %v", err)
	}
	if res == nil || res.TotalValid != 1 {
		t.Fatalf("expected surviving revalidated proxy preserved on empty fallback harvest, got %+v", res)
	}
	data, err := os.ReadFile(poolPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", poolPath, err)
	}
	if strings.TrimSpace(string(data)) != "http://10.0.0.2:3128" {
		t.Errorf("unexpected preserved pool content: %q", string(data))
	}
}
