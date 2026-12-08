package wildcard_flow_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/runner"
	"github.com/vishnu303/argus/pkg/tools"
	"github.com/vishnu303/argus/pkg/wildcard_flow"
)

func TestSourceMapCandidates(t *testing.T) {
	tests := []struct {
		name string
		js   string
		body string
		want []string
	}{
		{
			name: "directive equal to .map fallback dedupes",
			js:   "https://example.com/static/app.js",
			body: "// code\n//# sourceMappingURL=app.js.map\n",
			want: []string{"https://example.com/static/app.js.map"},
		},
		{
			name: "relative directive resolved against js url",
			js:   "https://example.com/static/app.js",
			body: "//# sourceMappingURL=../maps/app.map\n",
			want: []string{
				"https://example.com/maps/app.map",
				"https://example.com/static/app.js.map",
			},
		},
		{
			name: "absolute directive url kept alongside fallback",
			js:   "https://example.com/app.js",
			body: "//# sourceMappingURL=https://cdn.example.com/app.js.map\n",
			want: []string{
				"https://cdn.example.com/app.js.map",
				"https://example.com/app.js.map",
			},
		},
		{
			name: "legacy @# directive honored",
			js:   "https://example.com/legacy.js",
			body: "//@ sourceMappingURL=legacy.map\n",
			want: []string{
				"https://example.com/legacy.map",
				"https://example.com/legacy.js.map",
			},
		},
		{
			name: "data uri skipped, fallback only",
			js:   "https://example.com/inline.js",
			body: "//# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozfQ==\n",
			want: []string{"https://example.com/inline.js.map"},
		},
		{
			name: "no body means fallback only",
			js:   "https://example.com/plain.js",
			body: "",
			want: []string{"https://example.com/plain.js.map"},
		},
		{
			name: "query and fragment stripped on fallback",
			js:   "https://example.com/static/app.js?v=123#section",
			body: "",
			want: []string{"https://example.com/static/app.js.map"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := wildcard_flow.SourceMapCandidates(tc.js, []byte(tc.body))
			if len(got) != len(tc.want) {
				t.Fatalf("SourceMapCandidates(%q) = %v; want %v", tc.js, got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Errorf("candidate[%d] = %q; want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestScanSourceMapContentRetainsHTTPURL(t *testing.T) {
	mapJSON := `{"sources":["webpack:///./src/config.js"],"sourcesContent":["const key = \"AIzaSyB9x7K3mN2pQ8rT5vW1yZ4cF6hJ0lM2nP4\";"]}`
	findings := wildcard_flow.ScanSourceMapContent([]byte(mapJSON), "https://cdn.example.com/static/app.js")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].URL != "https://cdn.example.com/static/app.js" {
		t.Errorf("expected JS URL preserved, got %q", findings[0].URL)
	}
	if findings[0].MatchedValue != "AIzaSyB9x7K3mN2pQ8rT5vW1yZ4cF6hJ0lM2nP4" {
		t.Errorf("expected MatchedValue populated, got %q", findings[0].MatchedValue)
	}
	if !strings.Contains(findings[0].Context, "webpack:///./src/config.js") {
		t.Errorf("expected source map path in context, got %q", findings[0].Context)
	}
}

func TestIsUsefulJSURL_EdgeCases(t *testing.T) {
	accept := []string{
		"https://app.example.com/assets/cloud3.js",
		"https://app.example.com/assets/revenue.js",
		"https://app.example.com/assets/app.mjs",
		"https://app.example.com/assets/worker.cjs",
		"https://app.example.com/assets/app.js.map",
	}
	for _, u := range accept {
		if !wildcard_flow.IsUsefulJSURL(u) {
			t.Errorf("expected IsUsefulJSURL(%q) == true", u)
		}
	}
	reject := []string{
		"https://app.example.com/vendor/lodash.min.js",
		"https://app.example.com/static/jquery.min.js",
	}
	for _, u := range reject {
		if wildcard_flow.IsUsefulJSURL(u) {
			t.Errorf("expected IsUsefulJSURL(%q) == false", u)
		}
	}
}

func TestExtractSubdomainsFromJS_TLDDomains(t *testing.T) {
	js := `const urls = ["https://portal.mov.example.com/v1", "https://logo.png.example.com/x", "bundle.js"];`
	subs := wildcard_flow.ExtractSubdomainsFromJS(js, "example.com")
	if !slices.Contains(subs, "portal.mov.example.com") || slices.Contains(subs, "logo.png.example.com") {
		t.Errorf("expected portal.mov.example.com kept and asset filename logo.png.example.com filtered, got %v", subs)
	}
	zipTLDSubs := wildcard_flow.ExtractSubdomainsFromJS(`https://api.acme.zip/v1 https://dev.brand.mov/app`, "acme.zip")
	if !slices.Contains(zipTLDSubs, "api.acme.zip") {
		t.Errorf("expected subdomain on .zip TLD domain to be preserved, got %v", zipTLDSubs)
	}
}

func TestExtractInlineSourceMap(t *testing.T) {
	mapJSON := `{"version":3,"sources":["src/config.ts"],"sourcesContent":["const SECRET = 'demo';"]}`
	b64 := base64.StdEncoding.EncodeToString([]byte(mapJSON))
	jsBody := []byte("console.log('hi');\n//# sourceMappingURL=data:application/json;charset=utf-8;base64," + b64 + "\n")

	decoded := wildcard_flow.ExtractInlineSourceMap(jsBody, 1024*1024)
	if string(decoded) != mapJSON {
		t.Fatalf("expected inline source map JSON %q, got %q", mapJSON, string(decoded))
	}
}

func TestRunJsluiceSecretsOnContent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script stub requires WSL/Linux")
	}
	tmpDir := t.TempDir()
	binDir := filepath.Join(tmpDir, "bin")
	_ = os.MkdirAll(binDir, 0755)
	stub := `#!/bin/sh
echo '{"kind":"AWSAccessKey","severity":"low","data":{"key":"AKIA1234567890ABCDEF"},"context":{"key":"AKIA1234567890ABCDEF"}}'
`
	_ = os.WriteFile(filepath.Join(binDir, "jsluice"), []byte(stub), 0755)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	cfg := config.DefaultConfig()
	tb := tools.New(&runner.NativeRunner{}, &cfg.Tools)
	c := &wildcard_flow.Ctx{Tb: tb}
	findings := wildcard_flow.RunJsluiceSecretsOnContent(c, context.Background(), []byte("var k='AKIA1234567890ABCDEF';"), "https://app.example.com/app.js")
	if len(findings) == 0 {
		t.Fatal("expected jsluice secret finding from content")
	}
}

func TestExtractEndpointsFromSourceMap_ResolvesOriginAndScope(t *testing.T) {
	mapJSON := `{"version":3,"sources":["https://other.org/api/v1/leak","/v1/users"],"sourcesContent":["const x = '/api/v2/orders';"]}`
	c := &wildcard_flow.Ctx{RunConfig: wildcard_flow.RunConfig{Domain: "example.com"}}
	eps := wildcard_flow.ExtractEndpointsFromSourceMapForTest([]byte(mapJSON), "https://app.example.com/static/app.js", c)

	if slices.Contains(eps, "https://other.org/api/v1/leak") {
		t.Errorf("expected off-scope source map URL excluded, got %v", eps)
	}
	if !slices.Contains(eps, "https://app.example.com/v1/users") || !slices.Contains(eps, "https://app.example.com/api/v2/orders") {
		t.Errorf("expected endpoints resolved against app.example.com origin, got %v", eps)
	}
}

func TestFetchJSFile_RejectsHTMLFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/spa.js" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<!DOCTYPE html><html><body>SPA</body></html>")
			return
		}
		if r.URL.Path == "/sniff.js" {
			_, _ = io.WriteString(w, "  <html lang=\"en\"><body>Fallback</body></html>")
			return
		}
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = io.WriteString(w, "console.log('ok');")
	}))
	defer srv.Close()

	client := srv.Client()
	ctx := context.Background()
	if body := wildcard_flow.FetchJSFileForTest(nil, ctx, client, srv.URL+"/spa.js", 1024*1024); body != nil {
		t.Errorf("expected text/html response rejected, got %q", string(body))
	}
	if body := wildcard_flow.FetchJSFileForTest(nil, ctx, client, srv.URL+"/sniff.js", 1024*1024); body != nil {
		t.Errorf("expected <html body without content-type rejected, got %q", string(body))
	}
	if body := wildcard_flow.FetchJSFileForTest(nil, ctx, client, srv.URL+"/ok.js", 1024*1024); string(body) != "console.log('ok');" {
		t.Errorf("expected valid JS body accepted, got %q", string(body))
	}
}

func TestExtractInlineSourceMap_Beyond2MB(t *testing.T) {
	mapJSON := `{"version":3,"sources":["src/app.ts"]}`
	b64 := base64.StdEncoding.EncodeToString([]byte(mapJSON))
	directive := []byte("//# sourceMappingURL=data:application/json;base64," + b64 + "\n")
	padding := bytes.Repeat([]byte("a"), 2*1024*1024+1024)
	jsBody := append(directive, padding...)

	decoded := wildcard_flow.ExtractInlineSourceMap(jsBody, 1024*1024)
	if string(decoded) != mapJSON {
		t.Fatalf("expected inline source map extracted past 2MB tail window, got %q", string(decoded))
	}
}
