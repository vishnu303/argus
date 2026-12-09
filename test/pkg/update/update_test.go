package update_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vishnu303/argus/pkg/update"
)

func TestIsNewer(t *testing.T) {
	tests := []struct {
		current string
		latest  string
		want    bool
	}{
		// Basic upgrades
		{"v1.0.0", "v1.1.0", true},
		{"v1.0.0", "v1.0.1", true},
		{"v1.0.0", "v2.0.0", true},
		{"1.0.0", "v1.0.1", true},
		{"v1.0.0", "1.0.1", true},

		// Same versions
		{"v1.0.0", "v1.0.0", false},
		{"v2.1.3", "v2.1.3", false},

		// Downgrades / Older latest
		{"v1.1.0", "v1.0.0", false},
		{"v1.0.1", "v1.0.0", false},
		{"v2.0.0", "v1.0.0", false},

		// Pre-releases
		{"v1.0.0-beta.1", "v1.0.0", true},
		{"v1.0.0-rc.1", "v1.0.0", true},
		{"v1.0.0", "v1.0.0-beta.1", false},
		{"v1.0.0-beta.1", "v1.0.0-beta.2", true},
		{"v1.0.0-beta.2", "v1.0.0-beta.1", false},

		// Dev builds (should not alert for new versions to prevent dev environment spam)
		{"dev", "v1.0.0", false},
		{"dev-dirty", "v1.0.0", false},
		{"", "v1.0.0", false},

		// Build metadata (+build) must be stripped and ignored in version comparison
		{"v1.0.0+linux", "v1.0.0", false},
		{"v1.0.0", "v1.0.0+20261130", false},
		{"v1.0.0+build.1", "v1.0.1+build.2", true},
		{"1.2.3+dirty", "v1.2.3", false},
	}

	for _, tt := range tests {
		t.Run(tt.current+" vs "+tt.latest, func(t *testing.T) {
			got := update.IsNewer(tt.current, tt.latest)
			if got != tt.want {
				t.Errorf("IsNewer(%q, %q) = %v; want %v", tt.current, tt.latest, got, tt.want)
			}
		})
	}
}

func TestParseVersionNumbers_DroppedComponent(t *testing.T) {
	nums, err := update.ParseVersionNumbers("1.2.3")
	if err != nil {
		t.Errorf("expected no error for '1.2.3', got %v", err)
	}
	if nums != [3]int{1, 2, 3} {
		t.Errorf("expected [1, 2, 3], got %v", nums)
	}

	numsShort, err := update.ParseVersionNumbers("1.2")
	if err != nil {
		t.Errorf("expected no error for '1.2', got %v", err)
	}
	if numsShort != [3]int{1, 2, 0} {
		t.Errorf("expected [1, 2, 0], got %v", numsShort)
	}

	_, err = update.ParseVersionNumbers("1.2.3.4")
	if err == nil {
		t.Error("expected error for 4-part version '1.2.3.4', got nil")
	}

	_, err = update.ParseVersionNumbers("1.a.3")
	if err == nil {
		t.Error("expected error for non-numeric version '1.a.3', got nil")
	}
}

func TestCheckForUpdates(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		respData := map[string]string{
			"tag_name": "v2.0.0",
			"html_url": "https://github.com/vishnu303/argus/releases/tag/v2.0.0",
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-RateLimit-Remaining", "60")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(respData)
	}))
	defer server.Close()

	// Override API base URL for testing via bridge pointer
	oldBase := *update.APIBaseURL
	*update.APIBaseURL = server.URL
	defer func() { *update.APIBaseURL = oldBase }()

	info, err := update.CheckForUpdates(context.Background(), "1.0.0")
	if err != nil {
		t.Fatalf("CheckForUpdates error: %v", err)
	}

	if info.LatestVersion != "v2.0.0" {
		t.Errorf("expected version 'v2.0.0', got %q", info.LatestVersion)
	}
	if info.URL != "https://github.com/vishnu303/argus/releases/tag/v2.0.0" {
		t.Errorf("expected URL match, got %q", info.URL)
	}
	if !info.IsNewer {
		t.Error("expected IsNewer to be true")
	}
}

func TestCheckForUpdates_CancelledContext(t *testing.T) {
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	oldBase := *update.APIBaseURL
	*update.APIBaseURL = server.URL
	defer func() { *update.APIBaseURL = oldBase }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := update.CheckForUpdates(ctx, "1.0.0"); err == nil {
		t.Fatal("expected an error from a cancelled context")
	}
	if hits != 0 {
		t.Fatalf("a cancelled context must not reach the network, got %d request(s)", hits)
	}
}

func TestCheckForUpdates_RateLimit403(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		http.Error(w, "rate limited", http.StatusForbidden)
	}))
	defer server.Close()

	oldBase := *update.APIBaseURL
	*update.APIBaseURL = server.URL
	defer func() { *update.APIBaseURL = oldBase }()

	_, err := update.CheckForUpdates(context.Background(), "1.0.0")
	if err == nil {
		t.Fatal("expected an error for a rate-limited response")
	}
	if !strings.Contains(err.Error(), "rate limit") {
		t.Fatalf("error should name the rate limit rather than the bare status, got: %v", err)
	}
}

func TestCheckForUpdates_RetryRebuildsRequest(t *testing.T) {
	var agents []string
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		agents = append(agents, r.Header.Get("User-Agent"))
		if attempts == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"tag_name":"v2.0.0","html_url":"https://example.invalid"}`))
	}))
	defer server.Close()

	oldBase := *update.APIBaseURL
	*update.APIBaseURL = server.URL
	defer func() { *update.APIBaseURL = oldBase }()

	info, err := update.CheckForUpdates(context.Background(), "1.0.0")
	if err != nil {
		t.Fatalf("CheckForUpdates error: %v", err)
	}
	if info.LatestVersion != "v2.0.0" {
		t.Errorf("expected v2.0.0 after retry, got %q", info.LatestVersion)
	}
	if attempts != 2 {
		t.Fatalf("expected exactly 2 attempts, got %d", attempts)
	}
	for i, ua := range agents {
		if ua != "argus-updater/1.0.0" {
			t.Errorf("attempt %d: the request must be rebuilt with its headers, User-Agent = %q", i+1, ua)
		}
	}
}

func TestCheckForUpdates_NoReleasesIsNotANetworkError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Not Found", http.StatusNotFound)
	}))
	defer server.Close()

	oldBase := *update.APIBaseURL
	*update.APIBaseURL = server.URL
	defer func() { *update.APIBaseURL = oldBase }()

	// /releases/latest 404s until the first release is published. Reporting that as a
	// connectivity failure sends users chasing a network problem that does not exist.
	_, err := update.CheckForUpdates(context.Background(), "1.0.0")
	if !errors.Is(err, update.ErrNoReleases) {
		t.Fatalf("a 404 must surface as ErrNoReleases, got: %v", err)
	}
}
