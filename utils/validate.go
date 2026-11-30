package utils

import (
	"fmt"
	neturl "net/url"
	"regexp"
	"strconv"
	"strings"
)

// domainLabelRegex validates standard domain labels (leading underscores are
// permitted on non-TLD labels for DNS challenge/SRV names like _acme-challenge).
var (
	domainLabelRegex = regexp.MustCompile(`^_?[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?$`)
	domainTLDRegex   = regexp.MustCompile(`^(?:[a-zA-Z]{2,}|(?i:xn--)[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?)$`)
)

// ValidateDomain checks if the given string is a valid domain name.
// Rejects empty strings, strings with path traversal, whitespace, labels > 63 chars,
// and anything that doesn't look like a real FQDN (including Punycode TLDs).
func ValidateDomain(domain string) error {
	if domain == "" {
		return fmt.Errorf("domain cannot be empty")
	}
	if len(domain) > 253 {
		return fmt.Errorf("domain too long: %d characters (max 253)", len(domain))
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return fmt.Errorf("invalid domain format: %q — expected something like example.com", domain)
	}
	for i, label := range labels {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("invalid domain format: %q — label %q length %d out of range (1..63)", domain, label, len(label))
		}
		if i == len(labels)-1 {
			if !domainTLDRegex.MatchString(label) {
				return fmt.Errorf("invalid domain format: %q — invalid TLD %q", domain, label)
			}
			continue
		}
		if !domainLabelRegex.MatchString(label) {
			return fmt.Errorf("invalid domain format: %q — expected something like example.com", domain)
		}
	}
	return nil
}

// IsValidHTTPURL reports whether s is an absolute http(s) URL with a hostname.
// Used to keep banner/progress/error noise emitted by crawlers out of URL
// files and the database.
func IsValidHTTPURL(s string) bool {
	parsed, err := neturl.Parse(strings.TrimSpace(s))
	if err != nil {
		return false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
	default:
		return false
	}
	return parsed.Hostname() != ""
}

// ParseScanID parses a string argument into a positive int64 scan ID.
// Returns a clear error message on invalid input instead of silently returning 0.
func ParseScanID(arg string) (int64, error) {
	id, err := strconv.ParseInt(arg, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid scan ID %q: must be a positive number", arg)
	}
	if id <= 0 {
		return 0, fmt.Errorf("invalid scan ID %d: must be a positive number", id)
	}
	return id, nil
}

// ParseDays parses a string argument into a positive int for day counts.
func ParseDays(arg string) (int, error) {
	days, err := strconv.Atoi(arg)
	if err != nil {
		return 0, fmt.Errorf("invalid number %q: must be a positive integer", arg)
	}
	if days < 1 {
		return 0, fmt.Errorf("days must be at least 1, got %d", days)
	}
	return days, nil
}
