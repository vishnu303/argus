package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vishnu303/argus/pkg/logger"
)

// githubRepo defines the canonical GitHub repository path for Argus
const githubRepo = "vishnu303/argus"

var apiBaseURL = "https://api.github.com"

// ErrNoReleases reports that the repository has no published releases, so there is nothing
// to compare the running version against. This is not a connectivity failure, and must not
// be reported as one.
var ErrNoReleases = errors.New("no releases published for this repository")

// sleepWithContext waits for d, returning false if ctx is cancelled first.
func sleepWithContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ReleaseInfo holds details about the latest available release.
type ReleaseInfo struct {
	LatestVersion string
	URL           string
	IsNewer       bool
}

// isRetryableStatus reports whether a GitHub API response is worth a second attempt.
// 403 is included because GitHub signals an exhausted unauthenticated rate limit with
// 403 rather than 429, and abuse detection blocks are also transient.
func isRetryableStatus(code int) bool {
	return code == http.StatusTooManyRequests ||
		code == http.StatusForbidden ||
		(code >= 500 && code <= 599)
}

// fetchLatestRelease performs the request, retrying once on rate limits or server errors.
// The request is rebuilt per attempt so a cancelled ctx is honoured immediately rather
// than blocking for the full client timeout on both attempts.
func fetchLatestRelease(ctx context.Context, url, currentVersion string) (*http.Response, error) {
	client := &http.Client{Timeout: 10 * time.Second}

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github.v3+json")
		req.Header.Set("User-Agent", fmt.Sprintf("argus-updater/%s", currentVersion))

		resp, err := client.Do(req)
		switch {
		case err != nil:
			lastErr = err
		case !isRetryableStatus(resp.StatusCode) || attempt == 1:
			return resp, nil
		default:
			_ = resp.Body.Close()
			lastErr = nil
		}

		if attempt == 0 && !sleepWithContext(ctx, 2*time.Second) {
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

// CheckForUpdates queries the GitHub Releases API to see if a newer version is available.
//
// Gap Notice: This function is check-only. It performs version check only
// and does NOT download, apply, or roll back releases. The self-update apply logic is
// deferred as a known gap until a security-reviewed installation path is provided.
func CheckForUpdates(ctx context.Context, currentVersion string) (*ReleaseInfo, error) {
	url := fmt.Sprintf("%s/repos/%s/releases/latest", apiBaseURL, githubRepo)

	resp, err := fetchLatestRelease(ctx, url, currentVersion)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// Log if rate limit is near exhaustion
	if remainingHeader := resp.Header.Get("X-RateLimit-Remaining"); remainingHeader != "" {
		if remaining, convErr := strconv.Atoi(remainingHeader); convErr == nil && remaining <= 3 {
			logger.FileDebug("update: GitHub API rate limit near zero: %d remaining", remaining)
		}
	}

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-RateLimit-Remaining") == "0" {
			return nil, fmt.Errorf("GitHub API rate limit exceeded — try again later")
		}
		// /releases/latest 404s until the first release is published.
		if resp.StatusCode == http.StatusNotFound {
			return nil, ErrNoReleases
		}
		return nil, fmt.Errorf("GitHub API returned status: %s", resp.Status)
	}

	var ghRelease struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&ghRelease); err != nil {
		return nil, err
	}

	info := &ReleaseInfo{
		LatestVersion: ghRelease.TagName,
		URL:           ghRelease.HTMLURL,
		IsNewer:       IsNewer(currentVersion, ghRelease.TagName),
	}

	return info, nil
}

// IsNewer compares the current version against the latest fetched version using SemVer rules.
//
// If the current version is "dev", empty "", or has a "dev-" prefix, this function
// returns false early to prevent update prompts on development builds.
func IsNewer(current, latest string) bool {
	if current == "dev" || current == "" || strings.HasPrefix(current, "dev-") {
		return false
	}

	currClean := cleanVersion(current)
	lateClean := cleanVersion(latest)

	currParts := strings.SplitN(currClean, "-", 2)
	lateParts := strings.SplitN(lateClean, "-", 2)

	currVer := currParts[0]
	lateVer := lateParts[0]

	currNums, errCurr := parseVersionNumbers(currVer)
	lateNums, errLate := parseVersionNumbers(lateVer)

	// Fall back to lexicographical string comparison if segment parsing fails
	if errCurr != nil || errLate != nil {
		return lateVer > currVer
	}

	// Compare major, minor, and patch numbers
	for i := 0; i < 3; i++ {
		if lateNums[i] > currNums[i] {
			return true
		}
		if lateNums[i] < currNums[i] {
			return false
		}
	}

	// Handle pre-releases (e.g. v1.0.0-beta.1)
	// Under SemVer: stable release > pre-release (e.g. v1.0.0 > v1.0.0-beta.1)
	hasCurrPre := len(currParts) > 1
	hasLatePre := len(lateParts) > 1

	if hasCurrPre && !hasLatePre {
		// Current is pre-release, latest is stable: latest is newer
		return true
	}
	if !hasCurrPre && hasLatePre {
		// Current is stable, latest is pre-release: current is newer
		return false
	}
	if hasCurrPre && hasLatePre {
		// Segment-by-segment comparison of numeric and lexicographical pre-release tags
		return comparePreRelease(lateParts[1], currParts[1])
	}

	return false
}

func cleanVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	if idx := strings.IndexByte(v, '+'); idx >= 0 {
		v = v[:idx]
	}
	return v
}

// parseVersionNumbers detects dropped components/4-part versions and returns an error
func parseVersionNumbers(v string) ([3]int, error) {
	parts := strings.Split(v, ".")
	var nums [3]int
	if len(parts) > 3 {
		return nums, fmt.Errorf("more than 3 components in version: %s", v)
	}
	for i := 0; i < 3; i++ {
		if i < len(parts) {
			n, err := strconv.Atoi(parts[i])
			if err != nil {
				return nums, fmt.Errorf("non-numeric component %q in version %q: %w", parts[i], v, err)
			}
			nums[i] = n
		}
	}
	return nums, nil
}

// comparePreRelease compares pre-release suffixes
func comparePreRelease(late, curr string) bool {
	lateSegs := strings.Split(late, ".")
	currSegs := strings.Split(curr, ".")

	minLen := len(lateSegs)
	if len(currSegs) < minLen {
		minLen = len(currSegs)
	}

	for i := 0; i < minLen; i++ {
		lSeg := lateSegs[i]
		cSeg := currSegs[i]

		if lSeg == cSeg {
			continue
		}

		lNum, errL := strconv.Atoi(lSeg)
		cNum, errC := strconv.Atoi(cSeg)

		if errL == nil && errC == nil {
			if lNum != cNum {
				return lNum > cNum
			}
		} else {
			if lSeg != cSeg {
				return lSeg > cSeg
			}
		}
	}

	return len(lateSegs) > len(currSegs)
}
