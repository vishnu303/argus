package wildcard_flow_test

import (
	"strings"
	"testing"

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
