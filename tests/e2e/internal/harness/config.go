// Package harness starts and drives g0efilter stacks for the Go e2e suite.
package harness

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// FilterMode is the agent's egress filtering mode.
type FilterMode string

// Supported filter modes.
const (
	FilterModeHTTPS     FilterMode = "https"
	FilterModeDNS       FilterMode = "dns"
	FilterModeDNSStrict FilterMode = "dns-strict"
)

const (
	defaultAgentImage      = "g0efilter:test"
	defaultProductionImage = "g0efilter:production"
)

// ReleaseImage is the last release, the baseline the throughput phase holds the
// candidate to. Renovate moves it to each new release.
//
// renovate: datasource=docker
const ReleaseImage = "g0lab/g0efilter:v0.11.5@sha256:922d82a7a149a328a08433b3890c1fa1cd03c1620d33e2cd740bc29d693c7656"

// AnchorImage is a fixed earlier release the weekly run also holds the candidate to,
// so regressions too small to fail one release cannot stack up unseen across several.
// Nothing moves it automatically: a person does, only when accepting a slower release.
const AnchorImage = "g0lab/g0efilter:v0.11.2@sha256:1bfe59462bb3153c9c840cd1c5bee86045c40ffced934311a2d6e8812f86f8f6"

// TesterImage is the workload every compose stack and cluster pod runs. Pinned so
// an upstream curl change (HTTP/3, ECH, larger handshakes) never changes the suite.
//
// renovate: datasource=docker
const TesterImage = "alpine/curl:8.24.0@sha256:3aaf960619a891cf5f18d433b878ca3d8a1080edac4d5df21ac8cb566c7929c9"

// StackConfig describes a test stack.
type StackConfig struct {
	Mode          FilterMode
	DefaultAction string
	LearningMode  bool
	Enforce       string

	NotifyURLs string

	// NotifyIgnore is the agent's NOTIFICATION_IGNORE_DOMAINS; empty alerts on every block.
	NotifyIgnore string

	// GrantsPath is the agent's GRANTS_PATH; empty leaves grants files off.
	GrantsPath string

	// HealthSocket serves the agent's health on HealthSocketInAgent, for a relay.
	HealthSocket bool

	// PolicyDir is bind-mounted at /app/policy. Leave empty to have the harness
	// allocate one per stack; its lifetime then matches the stack, not the test
	// that happened to start it (shared stacks outlive their first test).
	PolicyDir string

	// AgentDNS sets the agent's resolver (compose `dns:`), so Docker's embedded resolver
	// forwards from the container's own namespace; empty keeps Docker's default.
	AgentDNS string

	AgentImage  string
	TesterImage string

	// AgentMemoryLimit caps the agent container's memory, in bytes; empty leaves it unlimited.
	AgentMemoryLimit string
}

// BaselineConfig is the default-deny stack the shared behavior phases use.
func BaselineConfig(t *testing.T, mode FilterMode) StackConfig {
	t.Helper()

	return StackConfig{
		Mode:          mode,
		DefaultAction: "deny",
		LearningMode:  false,
		Enforce:       "block",
		NotifyURLs:    "",
		GrantsPath:    "",
		HealthSocket:  false,
		PolicyDir:     "",
		AgentImage:    Env("G0EFILTER_IMAGE", defaultAgentImage),
		TesterImage:   Env("E2E_TESTER_IMAGE", TesterImage),
	}
}

// LearningConfig never blocks and reports unlisted hosts instead.
func LearningConfig(t *testing.T, mode FilterMode) StackConfig {
	t.Helper()

	cfg := BaselineConfig(t, mode)
	cfg.LearningMode = true

	return cfg
}

// AuditConfig is dry-run enforcement: would-be blocks are logged and allowed.
func AuditConfig(t *testing.T, mode FilterMode) StackConfig {
	t.Helper()

	cfg := BaselineConfig(t, mode)
	cfg.Enforce = "audit"

	return cfg
}

// NotifyConfig points the agent at the sink, which is never allow-listed: the
// agent has to reach its own notification server without policy permitting it.
func NotifyConfig(t *testing.T, mode FilterMode) StackConfig {
	t.Helper()

	cfg := BaselineConfig(t, mode)
	cfg.NotifyURLs = NotifySinkURLs

	return cfg
}

// DNSStrictConfig enforces at connection time from the resolved-IP sets.
func DNSStrictConfig(t *testing.T) StackConfig {
	t.Helper()

	return BaselineConfig(t, FilterModeDNSStrict)
}

// newPolicyDir creates a policy mount owned by the stack, not the test: a shared stack
// outlives its starter, and the agent's user needs the directory world-writable.
func newPolicyDir() (string, error) {
	dir, err := os.MkdirTemp("", "g0efilter-policy-")
	if err != nil {
		return "", fmt.Errorf("create policy dir: %w", err)
	}

	err = os.Chmod(dir, 0o777) //nolint:gosec // shared with a container user
	if err != nil {
		return "", fmt.Errorf("chmod policy dir: %w", err)
	}

	return dir, nil
}

func (c StackConfig) fingerprint() string {
	return strings.Join([]string{
		string(c.Mode), c.DefaultAction, strconv.FormatBool(c.LearningMode), c.Enforce,
		c.NotifyURLs, c.NotifyIgnore, c.GrantsPath, c.PolicyDir, c.AgentImage, c.TesterImage, c.AgentMemoryLimit,
	}, "|")
}

// ModeFromEnv reads E2E_FILTER_MODE, defaulting to https.
func ModeFromEnv(t *testing.T) FilterMode {
	t.Helper()

	switch mode := FilterMode(strings.ToLower(Env("E2E_FILTER_MODE", string(FilterModeHTTPS)))); mode {
	case FilterModeHTTPS, FilterModeDNS, FilterModeDNSStrict:
		return mode
	default:
		t.Fatalf("unsupported E2E_FILTER_MODE %q (want https, dns or dns-strict)", mode)

		return ""
	}
}

// Env reads a string environment variable with a fallback.
func Env(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}

	return fallback
}

// EnvInt reads an integer environment variable with a fallback.
func EnvInt(name string, fallback int) int {
	v, err := strconv.Atoi(Env(name, ""))
	if err != nil {
		return fallback
	}

	return v
}

// EnvDuration reads a duration environment variable with a fallback.
func EnvDuration(name string, fallback time.Duration) time.Duration {
	d, err := time.ParseDuration(Env(name, ""))
	if err != nil {
		return fallback
	}

	return d
}
