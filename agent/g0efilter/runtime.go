package g0efilter

import (
	"errors"
	"fmt"
	"slices"

	"github.com/g0lab/g0efilter/agent/actions"
	"github.com/g0lab/g0efilter/agent/policy"
)

const (
	enforcementAudit = "audit"
	enforcementBlock = "block"
)

var (
	errRuntimeConfig = errors.New("invalid runtime configuration")
	errBelowFloor    = errors.New("below the enforcement floor")
)

// datapath is the set of settings the policy document's runtime block replaces as a unit.
type datapath struct {
	mode         string
	dnsUpstreams []string
	auditMode    bool
	dnsHardening bool
	dnsRateQPS   int
	dnsRateBurst int
}

// datapathOf snapshots the environment's settings, so a later policy that drops the
// runtime block reverts to them instead of keeping the last overlay in force.
func datapathOf(cfg config) datapath {
	return datapath{
		mode:         cfg.mode,
		dnsUpstreams: cloneUpstreams(cfg.dnsUpstreams),
		auditMode:    cfg.auditMode,
		dnsHardening: cfg.dnsHardening,
		dnsRateQPS:   cfg.dnsRateQPS,
		dnsRateBurst: cfg.dnsRateBurst,
	}
}

// sameDatapath keeps the nil/empty upstream distinction cloneUpstreams preserves.
func sameDatapath(a, b datapath) bool {
	return a.mode == b.mode &&
		(a.dnsUpstreams == nil) == (b.dnsUpstreams == nil) &&
		slices.Equal(a.dnsUpstreams, b.dnsUpstreams) &&
		a.auditMode == b.auditMode &&
		a.dnsHardening == b.dnsHardening &&
		a.dnsRateQPS == b.dnsRateQPS &&
		a.dnsRateBurst == b.dnsRateBurst
}

func withDatapath(cfg config, next datapath) config {
	cfg.mode = next.mode
	cfg.dnsUpstreams = cloneUpstreams(next.dnsUpstreams)
	cfg.auditMode = next.auditMode
	cfg.dnsHardening = next.dnsHardening
	cfg.dnsRateQPS = next.dnsRateQPS
	cfg.dnsRateBurst = next.dnsRateBurst

	return cfg
}

// cloneUpstreams keeps the nil/empty distinction: a non-nil empty slice selects resolver discovery.
func cloneUpstreams(upstreams []string) []string {
	if upstreams == nil {
		return nil
	}

	out := make([]string, len(upstreams))
	copy(out, upstreams)

	return out
}

// withRuntime overlays the runtime block, replacing the environment as a unit rather
// than field by field, and refuses a result below the enforcement floor.
func withRuntime(cfg config, pol *policy.Policy) (config, error) {
	next, err := overlayRuntime(cfg, pol)
	if err != nil {
		return cfg, err
	}

	err = checkEnforcementFloor(next, pol)
	if err != nil {
		return cfg, err
	}

	return next, nil
}

// SECURITY: checkEnforcementFloor holds a sidecar given ENFORCE_FLOOR=block to
// blocking what no rule allows. Where filtering is mandatory, a policy edited after
// admission must not switch it to audit, default_action: allow or learning mode.
func checkEnforcementFloor(cfg config, pol *policy.Policy) error {
	switch {
	case cfg.enforceFloor == "":
		return nil
	case cfg.enforceFloor != enforcementBlock:
		return fmt.Errorf("%w: ENFORCE_FLOOR must be %s or unset, not %q", errRuntimeConfig, enforcementBlock,
			cfg.enforceFloor)
	case cfg.auditMode:
		return fmt.Errorf("%w: enforcement audit with ENFORCE_FLOOR=%s", errBelowFloor, enforcementBlock)
	case effectiveDefaultAllow(cfg, pol):
		return fmt.Errorf("%w: default_action allow with ENFORCE_FLOOR=%s", errBelowFloor, enforcementBlock)
	case cfg.learningMode:
		return fmt.Errorf("%w: learning mode with ENFORCE_FLOOR=%s", errBelowFloor, enforcementBlock)
	}

	return nil
}

func overlayRuntime(cfg config, pol *policy.Policy) (config, error) {
	settings := pol.Runtime
	if settings == nil {
		// The block is declarative, so dropping it reverts to the environment rather
		// than leaving the settings a previous policy overlaid still in force.
		return withDatapath(cfg, cfg.bootstrap), nil
	}

	mode, err := runtimeMode(settings.Mode)
	if err != nil {
		return cfg, err
	}

	err = validateEnforcement(settings.Enforcement)
	if err != nil {
		return cfg, err
	}

	err = validateRates(settings.DNSRateQPS, settings.DNSRateBurst)
	if err != nil {
		return cfg, err
	}

	err = policy.ValidateDNSUpstreams(settings.DNSUpstreams)
	if err != nil {
		return cfg, fmt.Errorf("%w: %w", errRuntimeConfig, err)
	}

	return withDatapath(cfg, datapath{
		mode:         mode,
		dnsUpstreams: append([]string{}, settings.DNSUpstreams...),
		auditMode:    settings.Enforcement == enforcementAudit,
		dnsHardening: settings.DNSHardening == nil || *settings.DNSHardening,
		dnsRateQPS:   settings.DNSRateQPS,
		dnsRateBurst: settings.DNSRateBurst,
	}), nil
}

func runtimeMode(mode string) (string, error) {
	if mode == "" {
		return actions.ModeHTTPS, nil
	}

	if mode != actions.ModeHTTPS && mode != actions.ModeDNS && mode != actions.ModeDNSStrict {
		return "", fmt.Errorf("%w: mode %q", errRuntimeConfig, mode)
	}

	return mode, nil
}

func validateEnforcement(enforcement string) error {
	if enforcement != "" && enforcement != enforcementBlock && enforcement != enforcementAudit {
		return fmt.Errorf("%w: enforcement %q", errRuntimeConfig, enforcement)
	}

	return nil
}

func validateRates(qps, burst int) error {
	if qps < 0 || burst < 0 {
		return fmt.Errorf("%w: DNS rate limits must not be negative", errRuntimeConfig)
	}

	return nil
}
