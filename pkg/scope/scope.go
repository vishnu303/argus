package scope

import (
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/vishnu303/argus/pkg/config"
)

// Scope manages in-scope and out-of-scope targets
type Scope struct {
	inScopePatterns  []*regexp.Regexp
	outScopePatterns []*regexp.Regexp
	excludeNets      []*net.IPNet
	allowedPorts     map[int]bool
}

// New creates a new Scope from config
func New(cfg *config.ScopeConfig) (*Scope, error) {
	s := &Scope{
		allowedPorts: make(map[int]bool),
	}

	var err error
	// Compile in-scope patterns
	s.inScopePatterns, err = compilePatterns(cfg.InScope)
	if err != nil {
		return nil, err
	}

	// Compile out-of-scope patterns
	s.outScopePatterns, err = compilePatterns(cfg.OutOfScope)
	if err != nil {
		return nil, err
	}

	// Parse excluded IP ranges
	for _, cidr := range cfg.ExcludeIPs {
		ipNet, err := parseIPOrCIDR(cidr)
		if err != nil {
			return nil, err
		}
		if ipNet != nil {
			s.excludeNets = append(s.excludeNets, ipNet)
		}
	}

	// Set allowed ports
	for _, port := range cfg.AllowedPorts {
		s.allowedPorts[port] = true
	}

	return s, nil
}

// parseIPOrCIDR parses a string which can be a single IP or CIDR network.
func parseIPOrCIDR(input string) (*net.IPNet, error) {
	input = strings.TrimSpace(input)
	_, ipNet, err := net.ParseCIDR(input)
	if err == nil {
		return ipNet, nil
	}

	ip := net.ParseIP(input)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP or CIDR: %q", input)
	}

	bits := 32
	if ip.To4() == nil {
		bits = 128
	}

	_, ipNet, err = net.ParseCIDR(fmt.Sprintf("%s/%d", input, bits))
	return ipNet, err
}

// compilePatterns is a helper that compiles a slice of string regex patterns,
// anchoring both ends unless the expression is already full-string anchored.
func compilePatterns(patterns []string) ([]*regexp.Regexp, error) {
	regexes := make([]*regexp.Regexp, 0, len(patterns))
	for _, pattern := range patterns {
		p := pattern
		hasPrefix := strings.HasPrefix(p, "^")
		hasSuffix := unescapedSuffixDollar(p)
		core := p
		if hasPrefix {
			core = core[1:]
		}
		if hasSuffix {
			core = core[:len(core)-1]
		}
		if !hasPrefix || !hasSuffix || hasTopLevelAlternation(core) {
			p = "^(?:" + core + ")$"
		}
		if !strings.HasPrefix(p, "(?i)") {
			p = "(?i)" + p
		}
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, err
		}
		regexes = append(regexes, re)
	}
	return regexes, nil
}

// unescapedSuffixDollar reports whether s ends with an unescaped '$'.
func unescapedSuffixDollar(s string) bool {
	if !strings.HasSuffix(s, "$") {
		return false
	}
	backslashes := 0
	for i := len(s) - 2; i >= 0 && s[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 0
}

// hasTopLevelAlternation reports whether s contains an unescaped '|' outside
// parenthesized groups and character classes.
func hasTopLevelAlternation(s string) bool {
	parenDepth := 0
	inClass := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if inClass {
			if c == ']' {
				inClass = false
			}
			continue
		}
		switch c {
		case '[':
			inClass = true
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '|':
			if parenDepth == 0 {
				return true
			}
		}
	}
	return false
}

// HasExplicitInScope reports whether explicit in-scope patterns were configured.
// When false, Scope.IsInScope allows any non-excluded host; callers anchoring to
// a scan target domain should enforce target-domain containment separately.
func (s *Scope) HasExplicitInScope() bool {
	return len(s.inScopePatterns) > 0
}

// IsInScope checks if a domain/host is in scope
func (s *Scope) IsInScope(target string) bool {
	target = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
	if target == "" {
		return false
	}
	if net.ParseIP(target) != nil && s.IsIPExcluded(target) {
		return false
	}

	// If no in-scope patterns defined, any non-excluded host is in scope.
	if len(s.inScopePatterns) == 0 {
		return !s.IsOutOfScope(target)
	}

	// Check if matches any in-scope pattern
	for _, re := range s.inScopePatterns {
		if re.MatchString(target) {
			return !s.IsOutOfScope(target)
		}
	}

	return false
}

// IsOutOfScope checks if a domain/host is explicitly out of scope
func (s *Scope) IsOutOfScope(target string) bool {
	target = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
	if target == "" {
		return false
	}

	for _, re := range s.outScopePatterns {
		if re.MatchString(target) {
			return true
		}
	}

	return false
}

// IsIPExcluded checks if an IP is in the excluded ranges
func (s *Scope) IsIPExcluded(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}

	for _, ipNet := range s.excludeNets {
		if ipNet.Contains(ip) {
			return true
		}
	}

	return false
}

// IsPortAllowed checks if a port is allowed
// If no ports are specified, all ports are allowed
func (s *Scope) IsPortAllowed(port int) bool {
	if len(s.allowedPorts) == 0 {
		return true
	}
	return s.allowedPorts[port]
}

// FilterDomains filters a list of domains to only in-scope ones, returning a fresh slice.
func (s *Scope) FilterDomains(domains []string) []string {
	var filtered []string
	for _, domain := range domains {
		if s.IsInScope(domain) && !s.IsIPExcluded(domain) {
			filtered = append(filtered, domain)
		}
	}
	return filtered
}

// Summary returns a string summary of the scope configuration
func (s *Scope) Summary() string {
	var parts []string

	if len(s.inScopePatterns) > 0 {
		parts = append(parts, "In-scope patterns defined")
	} else {
		parts = append(parts, "All domains in scope")
	}

	if len(s.outScopePatterns) > 0 {
		parts = append(parts, "Out-of-scope patterns defined")
	}

	if len(s.excludeNets) > 0 {
		parts = append(parts, "IP exclusions defined")
	}

	if len(s.allowedPorts) > 0 {
		parts = append(parts, "Port restrictions active")
	}

	return strings.Join(parts, ", ")
}

// WildcardScope creates a scope for a wildcard domain
// e.g., "example.com" allows "*.example.com" and "example.com"
func WildcardScope(domain string) (*Scope, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))

	// Escape dots for regex
	escapedDomain := strings.ReplaceAll(domain, ".", "\\.")

	// Pattern: exact domain or any subdomain
	pattern := "^(" + escapedDomain + "|.*\\." + escapedDomain + ")$"

	cfg := &config.ScopeConfig{
		InScope: []string{pattern},
	}

	return New(cfg)
}

// ValidateTarget checks if a target should be scanned based on scope rules
func (s *Scope) ValidateTarget(domain string, ip string, port int) bool {
	if len(s.inScopePatterns) > 0 && domain == "" {
		return false // IP-only target + scope rules = deny
	}

	// Check domain scope
	if domain != "" && !s.IsInScope(domain) {
		return false
	}

	// Check IP exclusion
	if ip != "" && s.IsIPExcluded(ip) {
		return false
	}

	// Check port allowlist
	if port > 0 && !s.IsPortAllowed(port) {
		return false
	}

	return true
}
