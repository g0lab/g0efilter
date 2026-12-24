package filter

import (
	"slices"
	"sync/atomic"
	"time"

	"github.com/g0lab/g0efilter/agent/policy"
)

// Rules is the domain allowlist the proxies consult, replaceable while they serve.
type Rules struct {
	current atomic.Pointer[ruleSet]
}

// ruleSet holds normalized patterns: dns-strict matches every rule on each query.
type ruleSet struct {
	allow     *hostMatcher
	permanent []policy.DomainRule
	grants    []policy.Grant // soonest to lapse first
}

// opening is what one allowed answer adds to the dns-strict sets: its protocol and
// port constraints (none: every port) and when it must close (zero: no cap).
type opening struct {
	rules []policy.DomainRule
	until time.Time
}

// NewRules builds Rules from the allowlist domain rules and the grants in force.
func NewRules(allow []policy.DomainRule, grants []policy.Grant) *Rules {
	r := &Rules{}
	r.Set(allow, grants)

	return r
}

// Set replaces the rules. Each decision, on a query, connection or HTTP request, uses
// one set throughout, so it never mixes two policies.
func (r *Rules) Set(allow []policy.DomainRule, grants []policy.Grant) {
	sorted := slices.Clone(grants)
	for i := range sorted {
		sorted[i].Rule.Pattern = normalizeDomain(sorted[i].Rule.Pattern)
	}

	permanent := slices.Clone(allow)
	for i := range permanent {
		permanent[i].Pattern = normalizeDomain(permanent[i].Pattern)
	}

	slices.SortStableFunc(sorted, func(a, b policy.Grant) int { return a.Lapses().Compare(b.Lapses()) })

	r.current.Store(newRuleSet(permanent, sorted))
}

// SECURITY: a grant stops admitting when it lapses here, at its expiry or its
// grants file's validUntil, whether or not the supervisor has withdrawn it yet,
// so a late or skipped timer never extends one.
func (r *Rules) load() *ruleSet {
	for {
		s := r.current.Load()

		now := time.Now()
		if len(s.grants) == 0 || s.grants[0].Lapses().After(now) {
			return s
		}

		lapsed := 0
		for lapsed < len(s.grants) && !s.grants[lapsed].Lapses().After(now) {
			lapsed++
		}

		next := newRuleSet(s.permanent, s.grants[lapsed:])
		if r.current.CompareAndSwap(s, next) {
			return next
		}
	}
}

// newRuleSet takes ownership of allow and grants, which are sorted soonest to lapse first.
func newRuleSet(allow []policy.DomainRule, grants []policy.Grant) *ruleSet {
	patterns := make([]string, 0, len(allow)+len(grants))

	for _, rule := range allow {
		patterns = append(patterns, rule.Pattern)
	}

	for _, g := range grants {
		patterns = append(patterns, g.Rule.Pattern)
	}

	return &ruleSet{allow: newMatcher(patterns), permanent: allow, grants: grants}
}

// openings lists what an answer for host opens, nothing when no rule covers it;
// a grant's opening closes when the grant lapses.
func (s *ruleSet) openings(host string) []opening {
	permanent, covered := constraintsFor(host, s.permanent)
	if covered && len(permanent) == 0 {
		return []opening{{}}
	}

	normalized := normalizeDomain(host)

	var out []opening

	for _, g := range s.grants {
		if !matchPattern(normalized, g.Rule.Pattern) {
			continue
		}

		var rules []policy.DomainRule
		if g.Rule.Constrained() {
			rules = []policy.DomainRule{g.Rule}
		}

		out = append(out, opening{rules: rules, until: g.Lapses()})
	}

	if covered {
		out = append(out, opening{rules: permanent, until: time.Time{}})
	}

	return out
}
