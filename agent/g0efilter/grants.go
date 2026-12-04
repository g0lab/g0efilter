package g0efilter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"time"

	"github.com/g0lab/g0efilter/agent/actions"
	"github.com/g0lab/g0efilter/agent/policy"
)

// grantsPollInterval is shorter than the policy's: an approval is waited on.
const grantsPollInterval = time.Second

var errGrantsPathIsPolicy = errors.New("GRANTS_PATH must name a file other than the policy")

// resolveGrantsPath keeps GRANTS_PATH only where the policy file is watched, the
// one source that grants can be merged into and kept current with.
func resolveGrantsPath(cfg config, lg *slog.Logger) (config, error) {
	if cfg.grantsPath == "" {
		return cfg, nil
	}

	if filepath.Clean(cfg.grantsPath) == filepath.Clean(cfg.policyPath) {
		return cfg, fmt.Errorf("%w: %s", errGrantsPathIsPolicy, cfg.grantsPath)
	}

	watch, reason := shouldWatchPolicy(cfg)
	if !watch {
		lg.Warn("grants_file.ignored", "path", cfg.grantsPath, "reason", reason)

		cfg.grantsPath = ""

		return cfg, nil
	}

	lg.Info("grants_file.enabled", "path", cfg.grantsPath, "interval", grantsPollInterval.String())

	return cfg, nil
}

// readPolicy reads the policy and merges in the grants file, if one is configured.
func readPolicy(cfg config, lg *slog.Logger) (*policy.Policy, error) {
	pol, err := policy.Read(cfg.policyPath)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}

	if cfg.grantsPath == "" {
		return pol, nil
	}

	grants, hash, err := policy.ReadGrants(cfg.grantsPath)
	pol.GrantsRead = hash

	if err == nil {
		err = checkFileGrants(cfg, pol, grants)
	}

	// SECURITY: the grants file has a less trusted writer than the policy, so a
	// bad one grants nothing rather than holding back the policy it rides with.
	if err != nil {
		lg.Error("policy.grants_rejected", "component", "policy", "path", cfg.grantsPath, "err", err)

		return pol, nil
	}

	pol.Grants = append(pol.Grants, grants...)
	pol.GrantsHash = hash

	return pol, nil
}

// checkFileGrants rejects grants the policy's mode cannot enforce. A policy that
// fails on its own is left for its caller to report.
func checkFileGrants(cfg config, pol *policy.Policy, grants []policy.Grant) error {
	next, err := withRuntime(cfg, pol)
	if err != nil {
		return nil //nolint:nilerr // the policy's own error surfaces from the reload
	}

	return checkDomainConstraints(&policy.Policy{Grants: grants}, next, effectiveDefaultAllow(next, pol))
}

// grantsFileHash is empty when no grants file is configured, or none can be read.
func grantsFileHash(path string) string {
	if path == "" {
		return ""
	}

	hash, err := policy.HashGrantsFile(path)
	if err != nil {
		return ""
	}

	return hash
}

// watched is what the policy watcher last saw: the hash of the policy applied,
// empty to have the next poll retry, and that of the grants file bytes read.
type watched struct {
	policy string
	grants string
}

// SECURITY: the grants file is recorded as the bytes the reload read, not those
// hashed before it, so a file replaced and put back meanwhile is not taken as
// applied. A rejected one is recorded as seen, but a failed apply clears the
// policy hash, so the policy poll retries the reload and no revocation strands.
func checkGrantsTick(
	ctx context.Context,
	cfg config,
	lg *slog.Logger,
	seen watched,
	reloadCh chan policyUpdate,
) watched {
	current := grantsFileHash(cfg.grantsPath)
	if current == seen.grants {
		return seen
	}

	lg.Info("policy.grants_change_detected", "path", cfg.grantsPath)

	pol, applied := reloadPolicy(ctx, cfg, lg, reloadCh)

	next := watched{policy: "", grants: current}
	if pol != nil {
		next.grants = pol.GrantsRead
	}

	if applied {
		next.policy = pol.Hash
	}

	return next
}

// activeGrants returns the grants in force at now and when the first of them
// lapses (zero when none is in force).
func activeGrants(grants []policy.Grant, now time.Time) ([]policy.Grant, time.Time) {
	var (
		active []policy.Grant
		next   time.Time
	)

	for _, g := range grants {
		if !g.Lapses().After(now) {
			continue
		}

		active = append(active, g)

		if next.IsZero() || g.Lapses().Before(next) {
			next = g.Lapses()
		}
	}

	return active, next
}

// COMPAT: this fires when the first grant in force lapses, at once if one has
// already (a rejected reload may have spanned it). Timers run on the monotonic
// clock, which stops while the host is suspended, so the wall clock is checked
// at least every poll interval.
func grantCheck(inForce []policy.Grant, now time.Time) <-chan time.Time {
	if len(inForce) == 0 {
		return nil
	}

	next := slices.MinFunc(inForce, func(a, b policy.Grant) int { return a.Lapses().Compare(b.Lapses()) }).Lapses()

	return time.After(min(max(next.Sub(now), 0), policyPollInterval))
}

// expireGrants withdraws the grants that have lapsed by now, in place.
func expireGrants(lg *slog.Logger, mode string, svc *services, now time.Time) {
	grants, _ := activeGrants(svc.pol.Grants, now)
	if slices.EqualFunc(grants, svc.grants, sameGrant) {
		return
	}

	before := svc.grants
	svc.applyPolicy(svc.pol, now)
	logGrantChanges(lg, mode, before, svc.grants, now)
}

// logGrantChanges records each grant that took effect, lapsed or was withdrawn
// between two sets in force. A changed expiry reads as one removed, one added.
func logGrantChanges(lg *slog.Logger, mode string, before, after []policy.Grant, now time.Time) {
	for _, g := range after {
		if !slices.ContainsFunc(before, func(b policy.Grant) bool { return sameGrant(b, g) }) {
			logGrant(lg, "policy.grant_added", mode, g)
		}
	}

	for _, g := range before {
		if slices.ContainsFunc(after, func(a policy.Grant) bool { return sameGrant(a, g) }) {
			continue
		}

		switch {
		case g.LapsedEarly(now):
			logGrant(lg, "policy.grant_expired", mode, g,
				"reason", "grants file not rewritten by its validUntil",
				"valid_until", g.Until.UTC().Format(time.RFC3339))
		case !g.Expires.After(now):
			logGrant(lg, "policy.grant_expired", mode, g)
		default:
			logGrant(lg, "policy.grant_removed", mode, g)
		}
	}
}

func logGrant(lg *slog.Logger, event, mode string, g policy.Grant, extra ...any) {
	lg.Info(event, append([]any{
		"component", "policy",
		"action", actions.ActionPolicy,
		"entry", g.Entry,
		"host", g.Rule.Pattern,
		"expires", g.Expires.UTC().Format(time.RFC3339),
		"mode", mode,
	}, extra...)...)
}

// sameGrant compares instants, not time.Time values, which differ by zone. A
// refreshed validUntil alone leaves a grant the same.
func sameGrant(a, b policy.Grant) bool {
	return a.Rule == b.Rule && a.Expires.Equal(b.Expires)
}

// appliesInPlace reports whether pol differs from what the running services enforce
// only in domain rules and grants, which the proxies take without a restart.
func appliesInPlace(cur, next config, running *services, pol *policy.Policy, now time.Time) bool {
	old := running.pol

	if !sameDatapath(datapathOf(cur), datapathOf(next)) ||
		effectiveDefaultAllow(cur, old) != effectiveDefaultAllow(next, pol) ||
		!slices.Equal(old.AllowIPs, pol.AllowIPs) ||
		!slices.Equal(old.DenyIPs, pol.DenyIPs) ||
		!slices.Equal(old.DenyDomains, pol.DenyDomains) {
		return false
	}

	// SECURITY: dns-strict has already opened the addresses the old rules resolved,
	// so withdrawing or shortening one needs the rebuild that clears them.
	return next.mode != actions.ModeDNSStrict || !narrows(old.AllowDomainRules, running.grants, pol, now)
}

// narrows reports whether pol withdraws a rule, or lapses a grant sooner, than the
// rules and grants in force.
func narrows(rules []policy.DomainRule, grants []policy.Grant, pol *policy.Policy, now time.Time) bool {
	for _, r := range rules {
		if !slices.Contains(pol.AllowDomainRules, r) {
			return true
		}
	}

	kept, _ := activeGrants(pol.Grants, now)

	for _, g := range grants {
		if slices.Contains(pol.AllowDomainRules, g.Rule) {
			continue
		}

		lasts := func(k policy.Grant) bool { return k.Rule == g.Rule && !k.Lapses().Before(g.Lapses()) }
		if !slices.ContainsFunc(kept, lasts) {
			return true
		}
	}

	return false
}
