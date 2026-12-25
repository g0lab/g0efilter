// Package policy parses and validates the allowlist policy file.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v4"
	"golang.org/x/net/idna"
)

var (
	errInvalidIP               = errors.New("invalid IP address")
	errInvalidDomain           = errors.New("invalid domain pattern")
	errInvalidRegex            = errors.New("invalid regex domain pattern")
	errInvalidWildcard         = errors.New("invalid wildcard domain pattern")
	errInvalidDefaultAction    = errors.New("invalid default_action (want allow or deny)")
	errPathTraversalNotAllowed = errors.New("path traversal not allowed")
	errNotRegularFile          = errors.New("not a regular file")
	errPolicyDocs              = errors.New("the policy holds more than one YAML document")
	errUnknownAllowlistField   = errors.New("unknown allowlist field")

	// ErrInvalidDNSUpstream means a runtime DNS upstream is not a usable host:port.
	ErrInvalidDNSUpstream = errors.New("invalid DNS upstream")
)

const (
	maxDomainLength = 253
	maxRegexLength  = 1024
)

// Valid default_action values.
const (
	DefaultActionDeny  = "deny"
	DefaultActionAllow = "allow"
)

// IsRegexPattern reports whether a domain entry is a slash-delimited regex, e.g. /^a\.b\.com$/.
func IsRegexPattern(s string) bool {
	return len(s) > 2 && strings.HasPrefix(s, "/") && strings.HasSuffix(s, "/")
}

// CompileDomainPattern compiles a /regex/ domain entry. The expression is anchored
// to the full host and matched case-insensitively. Go's RE2 engine guarantees
// linear-time matching, so untrusted patterns cannot cause catastrophic backtracking.
func CompileDomainPattern(pattern string) (*regexp.Regexp, error) {
	if !IsRegexPattern(pattern) {
		return nil, fmt.Errorf("%w: %s", errInvalidRegex, pattern)
	}

	inner := pattern[1 : len(pattern)-1]
	if len(inner) > maxRegexLength {
		return nil, fmt.Errorf("%w (too long): %s", errInvalidRegex, pattern)
	}

	re, err := regexp.Compile(`\A(?i:` + inner + `)\z`)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", errInvalidRegex, pattern, err)
	}

	return re, nil
}

// CompileWildcardPattern compiles a domain pattern containing '*' into an anchored,
// case-insensitive regexp. Each '*' matches one or more characters including dots,
// so sub.*.sub.domain.com covers any label depth between the literal parts -
// consistent with a leading *.domain.com matching any subdomain level.
func CompileWildcardPattern(pattern string) (*regexp.Regexp, error) {
	err := validateWildcardStructure(pattern)
	if err != nil {
		return nil, err
	}

	parts := strings.Split(pattern, "*")
	for i, chunk := range parts {
		if !isValidWildcardChunk(chunk) {
			return nil, fmt.Errorf("%w (invalid characters): %s", errInvalidWildcard, pattern)
		}

		parts[i] = regexp.QuoteMeta(strings.ToLower(chunk))
	}

	re, err := regexp.Compile(`\A(?i:` + strings.Join(parts, `.+`) + `)\z`)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", errInvalidWildcard, pattern, err)
	}

	return re, nil
}

func validateWildcardStructure(pattern string) error {
	if !strings.Contains(pattern, "*") || pattern == "*" {
		return fmt.Errorf("%w: %s", errInvalidWildcard, pattern)
	}

	if len(pattern) > maxDomainLength {
		return fmt.Errorf("%w (too long): %s", errInvalidWildcard, pattern)
	}

	if strings.Contains(pattern, "**") {
		return fmt.Errorf("%w (consecutive wildcards): %s", errInvalidWildcard, pattern)
	}

	if strings.Contains(pattern, "..") || strings.HasPrefix(pattern, ".") || strings.HasSuffix(pattern, ".") {
		return fmt.Errorf("%w (dot placement): %s", errInvalidWildcard, pattern)
	}

	if !strings.Contains(pattern, ".") {
		return fmt.Errorf("%w (need at least one dot): %s", errInvalidWildcard, pattern)
	}

	return nil
}

// isValidWildcardChunk allows only hostname characters in the literal parts of a wildcard pattern.
func isValidWildcardChunk(chunk string) bool {
	for _, r := range chunk {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			continue
		}

		return false
	}

	return true
}

// validateIP validates an IP address or CIDR range, accepting both IPv4 and IPv6.
// Rejects addresses with ports (e.g. 1.2.3.4:80 or [::1]:80) and scoped IPv6 (e.g. fe80::1%eth0).
//

func validateIP(ip string) error {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return fmt.Errorf("%w: empty", errInvalidIP)
	}

	// Reject bracketed IPv6 with port (e.g. [::1]:80)
	if strings.HasPrefix(ip, "[") {
		return fmt.Errorf("%w (contains port): %s", errInvalidIP, ip)
	}

	// Reject scoped/zone IPv6 (e.g. fe80::1%eth0) - not useful for egress filtering
	if strings.Contains(ip, "%") {
		return fmt.Errorf("%w (scoped address): %s", errInvalidIP, ip)
	}

	// Reject IPv4 host:port (e.g. 1.2.3.4:80) - exactly one colon and contains a dot
	if i := strings.LastIndexByte(ip, ':'); i != -1 && strings.Count(ip, ":") == 1 && strings.Contains(ip, ".") {
		return fmt.Errorf("%w (contains port): %s", errInvalidIP, ip)
	}

	return validateAddress(ip)
}

// validateAddress parses an address or range already free of brackets, ports and zones.
func validateAddress(ip string) error {
	if strings.Contains(ip, "/") {
		prefix, err := netip.ParsePrefix(ip)
		if err != nil {
			return fmt.Errorf("%w range: %s", errInvalidIP, ip)
		}

		return refuseIPv4Mapped(ip, prefix.Addr())
	}

	parsed := net.ParseIP(ip)
	if parsed == nil {
		return fmt.Errorf("%w: %s", errInvalidIP, ip)
	}

	// net.ParseIP holds dotted IPv4 in its mapped form too, so only a colon form can be mapped.
	addr, _ := netip.AddrFromSlice(parsed)
	if strings.Contains(ip, ":") {
		return refuseIPv4Mapped(ip, addr)
	}

	return nil
}

// refuseIPv4Mapped refuses an IPv4-mapped IPv6 form: the kernel keys IPv4 sets by
// four bytes, so one entry written that way would leave the whole ruleset unapplied.
func refuseIPv4Mapped(entry string, addr netip.Addr) error {
	if addr.Is4In6() {
		return fmt.Errorf("%w (IPv4-mapped; write it as IPv4, %s): %s", errInvalidIP, addr.Unmap(), entry)
	}

	return nil
}

// matchesEveryName reports a wildcard made only of "*" labels, such as "*" or "*.*",
// which in an allowlist would leave a default-deny policy open.
func matchesEveryName(domain string) bool {
	for label := range strings.SplitSeq(strings.TrimSuffix(domain, "."), ".") {
		if label != "*" {
			return false
		}
	}

	return true
}

// validateDomain validates a domain pattern, accepting wildcards, /regex/ entries,
// and ensuring valid DNS format for literal names.
func validateDomain(domain string) error {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return fmt.Errorf("%w: empty", errInvalidDomain)
	}

	if matchesEveryName(domain) {
		return fmt.Errorf("%w (matches every name; set default_action: allow for an open policy, "+
			"or use audit or learning mode to see what a workload reaches): %s", errInvalidWildcard, domain)
	}

	if IsRegexPattern(domain) {
		_, err := CompileDomainPattern(domain)

		return err
	}

	orig := domain

	// Leading "*." with no other wildcards keeps the strict per-label validation below
	if after, ok := strings.CutPrefix(domain, "*."); ok && !strings.Contains(after, "*") {
		domain = after
		if domain == "" {
			return fmt.Errorf("%w: %s", errInvalidDomain, orig)
		}
	} else if strings.Contains(domain, "*") {
		// Mid-name wildcards (e.g. sub.*.sub.domain.com) validate by compiling
		_, err := CompileWildcardPattern(strings.TrimSuffix(domain, "."))

		return err
	}

	// Single trailing dot is fine
	domain = strings.TrimSuffix(domain, ".")

	ascii, err := domainToASCII(domain, orig)
	if err != nil {
		return err
	}

	err = validateDomainLabels(ascii, orig)
	if err != nil {
		return err
	}

	return nil
}

// domainToASCII converts a domain to ASCII using IDNA and validates basic structure.
func domainToASCII(domain, orig string) (string, error) {
	ascii, err := idna.Lookup.ToASCII(domain)
	if err != nil || ascii == "" {
		return "", fmt.Errorf("%w: %s", errInvalidDomain, orig)
	}

	// Reject IP literals sneaking in as "domains"
	if ip := net.ParseIP(ascii); ip != nil {
		return "", fmt.Errorf("%w (IP literal): %s", errInvalidDomain, orig)
	}

	if len(ascii) > maxDomainLength {
		return "", fmt.Errorf("%w (too long): %s", errInvalidDomain, orig)
	}

	if strings.HasPrefix(ascii, ".") || strings.HasSuffix(ascii, ".") || strings.Contains(ascii, "..") {
		return "", fmt.Errorf("%w: %s", errInvalidDomain, orig)
	}

	if !strings.Contains(ascii, ".") {
		return "", fmt.Errorf("%w (need at least one dot): %s", errInvalidDomain, orig)
	}

	return ascii, nil
}

func validateDomainLabels(ascii, orig string) error {
	labels := strings.Split(ascii, ".")
	for idx, label := range labels {
		if l := len(label); l < 1 || l > 63 {
			return fmt.Errorf("%w (label length): %s", errInvalidDomain, orig)
		}

		err := validateLabelChars(label, orig)
		if err != nil {
			return err
		}

		lower := strings.ToLower(label)
		if lower[0] == '-' || lower[len(lower)-1] == '-' {
			return fmt.Errorf("%w (hyphen position): %s", errInvalidDomain, orig)
		}

		// A numeric final label makes URL parsers and inet_aton read the name as an
		// IPv4 address, in decimal or in hex (1.2.3.0x4).
		if idx == len(labels)-1 && (isAllDigits(lower) || isHexNumber(lower)) {
			return fmt.Errorf("%w (numeric TLD): %s", errInvalidDomain, orig)
		}
	}

	return nil
}

// validateLabelChars ensures a domain label contains only valid characters (a-z, 0-9, hyphen).
func validateLabelChars(label, orig string) error {
	for _, r := range label {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			continue
		}

		if unicode.IsUpper(r) {
			continue
		}

		return fmt.Errorf("%w (label chars): %s", errInvalidDomain, orig)
	}

	return nil
}

func isHexNumber(s string) bool {
	digits, ok := strings.CutPrefix(s, "0x")

	return ok && strings.Trim(digits, "0123456789abcdef") == ""
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}

	return true
}

// AllowList defines a list of IPs and domains (used for both allowlist and denylist).
type AllowList struct {
	IPs     []string `yaml:"ips"`
	Domains []string `yaml:"domains"`
}

// Config is the YAML shape of the policy file.
type Config struct {
	Runtime       *Runtime  `yaml:"runtime,omitempty"`
	DefaultAction string    `yaml:"default_action,omitempty"` //nolint:tagliatelle // policy file uses snake_case
	AllowList     AllowList `yaml:"allowlist"`
	DenyList      AllowList `yaml:"denylist,omitempty"`
	// Grants is a top-level list so allowlist.domains stays plain strings, and an
	// agent that predates it ignores it rather than allowing more.
	Grants []GrantEntry `yaml:"grants,omitempty"`
}

// Policy is the validated, normalized policy.
// DefaultAction is "" when the policy file does not set it (caller applies its default).
type Policy struct {
	Runtime       *Runtime
	Hash          string
	DefaultAction string
	AllowIPs      []string
	AllowDomains  []string
	DenyIPs       []string
	DenyDomains   []string
	// AllowDomainRules preserves the constraints stripped from AllowDomains.
	AllowDomainRules []DomainRule
	// Grants includes lapsed entries; the agent applies those in force.
	Grants []Grant
	// GrantsHash is the SHA-256 of the grants file merged into Grants; empty when none was.
	GrantsHash string
	// GrantsRead is the SHA-256 of the grants file bytes read, merged or rejected.
	GrantsRead string
}

// Runtime holds reloadable proxy settings; a present block replaces the environment as a unit.
type Runtime struct {
	Mode         string   `yaml:"mode"`
	Enforcement  string   `yaml:"enforcement"`
	DNSUpstreams []string `yaml:"dnsUpstreams"`
	DNSHardening *bool    `yaml:"dnsHardening"`
	DNSRateQPS   int      `yaml:"dnsRateQps"`
	DNSRateBurst int      `yaml:"dnsRateBurst"`
}

// ValidateDNSUpstreams checks each runtime DNS upstream is a host:port the proxy can
// dial. The controller applies it at admission, so both refuse the same values.
func ValidateDNSUpstreams(upstreams []string) error {
	for _, upstream := range upstreams {
		host, port, err := net.SplitHostPort(upstream)
		if err != nil || host == "" {
			return fmt.Errorf("%w: %q must be host:port", ErrInvalidDNSUpstream, upstream)
		}

		number, convErr := strconv.Atoi(port)
		if convErr != nil || number < 1 || number > 65535 {
			return fmt.Errorf("%w: %q must be host:port", ErrInvalidDNSUpstream, upstream)
		}
	}

	return nil
}

// loadConfig reads and parses a YAML policy file with path validation.
func loadConfig(file string) (Config, error) {
	cfg, _, err := loadSnapshot(file)

	return cfg, err
}

func loadSnapshot(file string) (Config, []byte, error) {
	var cfg Config

	// Validate file path to prevent directory traversal
	cleanPath := filepath.Clean(file)

	if strings.Contains(cleanPath, "..") {
		return cfg, nil, fmt.Errorf("%w: %s", errPathTraversalNotAllowed, file)
	}

	// Ensure file is readable regular file
	fileInfo, err := os.Stat(cleanPath)
	if err != nil {
		return cfg, nil, fmt.Errorf("error accessing file: %w", err)
	}

	if !fileInfo.Mode().IsRegular() {
		return cfg, nil, fmt.Errorf("%w: %s", errNotRegularFile, cleanPath)
	}

	data, err := os.ReadFile(cleanPath)
	if err != nil {
		return cfg, nil, fmt.Errorf("error reading file: %w", err)
	}

	err = decodeOnly(data, &cfg)
	if err != nil {
		return cfg, nil, fmt.Errorf("error parsing YAML: %w", err)
	}

	return cfg, data, nil
}

// decodeOnly decodes the one document data may hold. Rules in a second would be
// ignored, which opens access when they are a denylist.
func decodeOnly(data []byte, cfg *Config) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))

	err := dec.Decode(cfg)

	for err == nil {
		var extra any

		err = dec.Decode(&extra)
		if err == nil && extra != nil {
			return errPolicyDocs
		}
	}

	if errors.Is(err, io.EOF) {
		return nil
	}

	return err //nolint:wrapcheck // the caller says what it was parsing
}

// warnUnknownKeys reports keys the document sets that this agent ignores, since a
// misspelled denylist opens access. They are no error: a later release may add some.
func warnUnknownKeys(lg *slog.Logger, file string, data []byte) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var strict Config

	err := dec.Decode(&strict)
	if err != nil && !errors.Is(err, io.EOF) {
		lg.Warn("policy.unknown_keys", "component", "policy", "file", file, "err", err)
	}
}

// ReadPolicy loads and validates the policy, returning only the allowlist IPs and domains.
// Kept for callers that predate denylist/default_action support.
func ReadPolicy(file string) ([]string, []string, error) {
	pol, err := Read(file)
	if err != nil {
		return nil, nil, err
	}

	return pol.AllowIPs, pol.AllowDomains, nil
}

// EnvOverride reports whether an environment policy replaces the policy file.
func EnvOverride() bool {
	allowIPs, allowDomains, denyIPs, denyDomains := envLists()

	return allowIPs != "" || allowDomains != "" || denyIPs != "" || denyDomains != ""
}

func envLists() (string, string, string, string) {
	return strings.TrimSpace(os.Getenv("ALLOWLIST_IPS")),
		strings.TrimSpace(os.Getenv("ALLOWLIST_DOMAINS")),
		strings.TrimSpace(os.Getenv("DENYLIST_IPS")),
		strings.TrimSpace(os.Getenv("DENYLIST_DOMAINS"))
}

// Read loads and validates the full policy, first checking environment variables
// (ALLOWLIST_IPS, ALLOWLIST_DOMAINS, DENYLIST_IPS, DENYLIST_DOMAINS), then falling
// back to the policy file if none are set.
func Read(file string) (*Policy, error) {
	lg := slog.Default()

	allowIPs, allowDomains, denyIPs, denyDomains := envLists()
	if allowIPs != "" || allowDomains != "" || denyIPs != "" || denyDomains != "" {
		lg.Debug("policy.read_start", "component", "policy", "source", "environment")

		return loadFromEnv(lg, allowIPs, allowDomains, denyIPs, denyDomains)
	}

	return ReadFile(file)
}

// ReadFile loads only the policy file, ignoring the environment policy override.
func ReadFile(file string) (*Policy, error) {
	lg := slog.Default()

	lg.Debug("policy.read_start", "component", "policy", "source", "file", "file", strings.TrimSpace(file))

	cfg, data, err := loadSnapshot(file)
	if err != nil {
		return nil, err
	}

	warnUnknownKeys(lg, file, data)

	defaultAction, err := validateDefaultAction(cfg.DefaultAction)
	if err != nil {
		return nil, err
	}

	pol := &Policy{DefaultAction: defaultAction, Runtime: cfg.Runtime, Hash: fmt.Sprintf("%x", sha256.Sum256(data))}

	pol.AllowIPs, pol.AllowDomainRules, err = validateLists(lg, file, cfg.AllowList, true)
	if err != nil {
		return nil, err
	}

	pol.AllowDomains = domainPatterns(pol.AllowDomainRules)

	var denyRules []DomainRule

	pol.DenyIPs, denyRules, err = validateLists(lg, file, cfg.DenyList, false)
	if err != nil {
		return nil, err
	}

	pol.DenyDomains = domainPatterns(denyRules)

	pol.Grants, err = validateGrants(lg, file, cfg.Grants)
	if err != nil {
		return nil, err
	}

	lg.Debug("policy.read_ok",
		"component", "policy",
		"source", "file",
		"file", file,
		"default_action", defaultAction,
		"ip_count", len(pol.AllowIPs),
		"domain_count", len(pol.AllowDomains),
		"deny_ip_count", len(pol.DenyIPs),
		"deny_domain_count", len(pol.DenyDomains),
		"grant_count", len(pol.Grants),
	)

	return pol, nil
}

func validateDefaultAction(action string) (string, error) {
	action = strings.ToLower(strings.TrimSpace(action))
	switch action {
	case "", DefaultActionDeny, DefaultActionAllow:
		return action, nil
	default:
		return "", fmt.Errorf("%w: %s", errInvalidDefaultAction, action)
	}
}

// validateLists validates one allowlist/denylist section, returning nil slices when empty.
// Port constraints are accepted only on the allowlist.
func validateLists(
	lg *slog.Logger, source string, list AllowList, allowPortConstraints bool,
) ([]string, []DomainRule, error) {
	cleanIPs, err := validateIPs(lg, source, list.IPs, allowPortConstraints)
	if err != nil {
		return nil, nil, err
	}

	domainRules, err := validateDomains(lg, source, list.Domains, allowPortConstraints)
	if err != nil {
		return nil, nil, err
	}

	if len(cleanIPs) == 0 {
		cleanIPs = nil
	}

	if len(domainRules) == 0 {
		domainRules = nil
	}

	return cleanIPs, domainRules, nil
}

func loadFromEnv(lg *slog.Logger, allowIPs, allowDomains, denyIPs, denyDomains string) (*Policy, error) {
	// Hash the environment lists, so health and logs report the active source rather than a file.
	digest := sha256.Sum256([]byte(strings.Join([]string{allowIPs, allowDomains, denyIPs, denyDomains}, "\x00")))
	pol := &Policy{Hash: hex.EncodeToString(digest[:])}

	var err error

	pol.AllowIPs, pol.AllowDomainRules, err = validateLists(lg, "env:ALLOWLIST", AllowList{
		IPs:     parseCommaSeparated(allowIPs),
		Domains: parseCommaSeparated(allowDomains),
	}, true)
	if err != nil {
		return nil, err
	}

	pol.AllowDomains = domainPatterns(pol.AllowDomainRules)

	var denyRules []DomainRule

	pol.DenyIPs, denyRules, err = validateLists(lg, "env:DENYLIST", AllowList{
		IPs:     parseCommaSeparated(denyIPs),
		Domains: parseCommaSeparated(denyDomains),
	}, false)
	if err != nil {
		return nil, err
	}

	pol.DenyDomains = domainPatterns(denyRules)

	lg.Debug("policy.read_ok",
		"component", "policy",
		"source", "environment",
		"ip_count", len(pol.AllowIPs),
		"domain_count", len(pol.AllowDomains),
		"deny_ip_count", len(pol.DenyIPs),
		"deny_domain_count", len(pol.DenyDomains),
	)

	return pol, nil
}

func parseCommaSeparated(input string) []string {
	if input == "" {
		return nil
	}

	parts := strings.Split(input, ",")
	result := make([]string, 0, len(parts))

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			result = append(result, part)
		}
	}

	return result
}

func validateIPs(lg *slog.Logger, file string, ips []string, allowPortConstraints bool) ([]string, error) {
	cleanIPs := make([]string, 0, len(ips))

	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}

		rule, err := ParseIPPortRule(ip)
		if err == nil && rule.Constrained() && !allowPortConstraints {
			err = fmt.Errorf("%w: %s", errPortOnDenylist, ip)
		}

		if err != nil {
			lg.Error("policy.validation_error",
				"component", "policy",
				"file", file,
				"field", "ip",
				"value", ip,
				"err", err,
			)

			return nil, fmt.Errorf("IP validation failed: %w", err)
		}

		lg.Debug("policy.ip_validated", "ip", ip)

		cleanIPs = append(cleanIPs, ip)
	}

	return cleanIPs, nil
}

func validateDomains(lg *slog.Logger, file string, domains []string, allowPortConstraints bool) ([]DomainRule, error) {
	rules := make([]DomainRule, 0, len(domains))

	for _, dom := range domains {
		dom = strings.TrimSpace(dom)
		if dom == "" {
			continue
		}

		rule, err := ParseDomainRule(dom)
		if err == nil && rule.Constrained() && !allowPortConstraints {
			err = fmt.Errorf("%w: %s", errPortOnDenylist, dom)
		}

		if err != nil {
			lg.Error("policy.validation_error",
				"component", "policy",
				"file", file,
				"field", "domain",
				"value", dom,
				"err", err,
			)

			return nil, fmt.Errorf("domain validation failed: %w", err)
		}

		lg.Debug("policy.domain_validated", "domain", rule.Pattern, "proto", rule.Proto, "port", rule.Port)

		rules = append(rules, rule)
	}

	return rules, nil
}

func domainPatterns(rules []DomainRule) []string {
	if len(rules) == 0 {
		return nil
	}

	patterns := make([]string, 0, len(rules))
	for _, r := range rules {
		patterns = append(patterns, r.Pattern)
	}

	return patterns
}

// AppendDomain validates and appends a domain to the policy file's allowlist.
// Returns an error if validation fails or file cannot be updated.
func AppendDomain(file string, domain string) error {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return fmt.Errorf("%w: empty", errInvalidDomain)
	}

	err := validateDomain(domain)
	if err != nil {
		return err
	}

	return appendToAllowlist(file, "domains", domain)
}

// AppendIP validates and appends an IP address or CIDR range to the policy file's allowlist.
// Returns an error if validation fails or file cannot be updated.
func AppendIP(file string, ip string) error {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return fmt.Errorf("%w: empty", errInvalidIP)
	}

	err := validateIP(ip)
	if err != nil {
		return err
	}

	return appendToAllowlist(file, "ips", ip)
}

// appendToAllowlist appends a value to the specified field in the allowlist.
func appendToAllowlist(file, field, value string) error {
	cfg, err := loadConfig(file)
	if err != nil {
		return fmt.Errorf("failed to load policy: %w", err)
	}

	// Check for duplicates
	switch field {
	case "domains":
		for _, d := range cfg.AllowList.Domains {
			if strings.EqualFold(d, value) {
				return nil // Already exists, no-op
			}
		}

		cfg.AllowList.Domains = append(cfg.AllowList.Domains, value)
	case "ips":
		if slices.Contains(cfg.AllowList.IPs, value) {
			return nil // Already exists, no-op
		}

		cfg.AllowList.IPs = append(cfg.AllowList.IPs, value)
	default:
		return fmt.Errorf("%w: %s", errUnknownAllowlistField, field)
	}

	// Write back to file
	data, err := marshalConfig(cfg)
	if err != nil {
		return fmt.Errorf("failed to marshal policy: %w", err)
	}

	cleanPath := filepath.Clean(file)

	//nolint:gosec // File permissions are intentionally 0644 for policy files
	err = os.WriteFile(cleanPath, data, 0o644)
	if err != nil {
		return fmt.Errorf("failed to write policy file: %w", err)
	}

	return nil
}

func marshalConfig(cfg Config) ([]byte, error) {
	var node yaml.Node

	err := node.Encode(cfg)
	if err != nil {
		return nil, fmt.Errorf("encode YAML node: %w", err)
	}

	quoteStringValues(&node)

	data, err := yaml.Marshal(&node)
	if err != nil {
		return nil, fmt.Errorf("marshal YAML node: %w", err)
	}

	return data, nil
}

func quoteStringValues(node *yaml.Node) {
	switch node.Kind {
	case yaml.StreamNode, yaml.DocumentNode, yaml.SequenceNode:
		for _, child := range node.Content {
			quoteStringValues(child)
		}
	case yaml.MappingNode:
		for i := 1; i < len(node.Content); i += 2 {
			quoteStringValues(node.Content[i])
		}
	case yaml.ScalarNode:
		if node.Tag == "!!str" {
			node.Style = yaml.SingleQuotedStyle
		}
	case yaml.AliasNode:
		if node.Alias != nil {
			quoteStringValues(node.Alias)
		}
	}
}
