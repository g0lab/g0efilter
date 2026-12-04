// Package actions defines shared action and filter mode constants used across
// multiple internal packages without introducing import cycles.
package actions

import "strings"

// Action constants represent the outcome of a filter decision.
const (
	ActionAllowed    = "ALLOWED"
	ActionBlocked    = "BLOCKED"
	ActionRedirected = "REDIRECTED"
	// ActionAudit marks traffic that would have been blocked but was allowed
	// because audit (dry-run) enforcement is active.
	ActionAudit = "AUDIT"
	// ActionPolicy marks a change to what the running policy allows, such as a
	// grant taking effect or lapsing, rather than a verdict on traffic.
	ActionPolicy = "POLICY"

	ModeHTTPS = "https"
	ModeDNS   = "dns"
	// ModeDNSStrict is DNS mode plus connection-time enforcement: resolved IPs of
	// allowed domains are pushed into a kernel timeout set and everything else drops.
	ModeDNSStrict = "dns-strict"
)

// KeyAlert is the structured-log attribute a producer sets to true to mark a
// record as a genuine enforcement event worth a notification. Alerting keys off
// this flag, not the action label, so audit-mode or benign events that carry a
// block-shaped action never page.
const KeyAlert = "alert"

// Of returns the upper-cased action attribute of a log record, or "" if it has none.
func Of(attrs map[string]any) string {
	v, _ := attrs["action"].(string)

	return strings.ToUpper(strings.TrimSpace(v))
}

// IsDecision reports whether action records an enforcement decision, the
// records the decision log and OTLP export carry.
func IsDecision(action string) bool {
	return action == ActionAllowed || action == ActionBlocked || action == ActionAudit || action == ActionPolicy
}

// IsAllowlistedIP reports whether a record is a connection to an allowlisted
// IP, which nftables passes and logs as ALLOWED with component nflog. They are
// too frequent for the terminal or export, so only the decision log keeps them.
func IsAllowlistedIP(attrs map[string]any) bool {
	component, _ := attrs["component"].(string)

	return Of(attrs) == ActionAllowed && strings.EqualFold(component, "nflog")
}
