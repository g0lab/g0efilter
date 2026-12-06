//nolint:testpackage // Need access to internal implementation details
package g0efilter

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/g0lab/g0efilter/agent/metrics"
	"github.com/g0lab/g0efilter/agent/policy"
)

// SECURITY: where filtering is mandatory, nothing the policy file or environment
// says may stop the sidecar blocking what no rule allows.
func TestTheEnforcementFloorRefusesWhateverWouldStopBlocking(t *testing.T) {
	t.Parallel()

	audit := &policy.Policy{Runtime: &policy.Runtime{Enforcement: enforcementAudit}}

	for name, tc := range map[string]struct {
		cfg  config
		pol  *policy.Policy
		want error
	}{
		"a runtime block asking for audit": {config{enforceFloor: "block"}, audit, errBelowFloor},
		"an environment asking for audit": {
			config{enforceFloor: "block", auditMode: true}, &policy.Policy{}, errBelowFloor,
		},
		"a policy whose default_action allows": {config{enforceFloor: "block"}, allowByDefault(), errBelowFloor},
		"an environment default of allow": {
			config{enforceFloor: "block", defaultAction: policy.DefaultActionAllow}, &policy.Policy{}, errBelowFloor,
		},
		"learning mode":           {config{enforceFloor: "block", learningMode: true}, &policy.Policy{}, errBelowFloor},
		"a floor it cannot honor": {config{enforceFloor: "audit"}, &policy.Policy{}, errRuntimeConfig},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			tc.cfg.bootstrap = datapathOf(tc.cfg)

			_, err := withRuntime(tc.cfg, tc.pol)
			if !errors.Is(err, tc.want) {
				t.Errorf("withRuntime() = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestTheEnforcementFloorAdmitsAPolicyThatBlocks(t *testing.T) {
	t.Parallel()

	for name, cfg := range map[string]config{
		"under the floor":   {enforceFloor: "block"},
		"without the floor": {auditMode: true},
	} {
		cfg.bootstrap = datapathOf(cfg)

		for _, pol := range []*policy.Policy{{}, {Runtime: &policy.Runtime{Enforcement: enforcementBlock}}} {
			_, err := withRuntime(cfg, pol)
			if err != nil {
				t.Errorf("%s: withRuntime(%+v) = %v, want nil", name, pol.Runtime, err)
			}
		}
	}

	cfg := config{}
	cfg.bootstrap = datapathOf(cfg)

	got, err := withRuntime(cfg, &policy.Policy{Runtime: &policy.Runtime{Enforcement: enforcementAudit}})
	if err != nil || !got.auditMode {
		t.Errorf("without a floor a policy may still ask for audit: %+v, %v", got, err)
	}
}

// The agent refuses to start rather than filter in audit where filtering is mandatory.
func TestAnAgentUnderTheFloorWillNotStartOnAnAuditPolicy(t *testing.T) {
	t.Parallel()

	cfg := config{
		policyPath:   policyFile(t, "runtime:\n  enforcement: audit\nallowlist:\n  domains:\n    - 'a.example'\n"),
		enforceFloor: "block",
		mode:         "https",
	}
	cfg.bootstrap = datapathOf(cfg)

	_, err := loadAndApplyPolicy(context.Background(), cfg, discardLogger())
	if !errors.Is(err, errBelowFloor) {
		t.Errorf("loadAndApplyPolicy() = %v, want a refusal below the floor", err)
	}
}

// A reload to audit is refused like any other bad policy: the blocking one stays.
func TestAReloadBelowTheEnforcementFloorKeepsThePreviousPolicy(t *testing.T) {
	t.Parallel()

	reporter := &recordedError{causes: nil}
	cfg := config{mode: "https", enforceFloor: "block", metrics: metrics.New(), policyErrors: reporter}
	cfg.bootstrap = datapathOf(cfg)

	done := make(chan bool, 1)
	upd := policyUpdate{
		hash: "audit",
		pol:  &policy.Policy{Runtime: &policy.Runtime{Enforcement: enforcementAudit}},
		done: done,
	}

	var svc *services

	got := applyReload(context.Background(), cfg, upd, discardLogger(), &svc)

	if got.auditMode {
		t.Error("the refused reload switched the running configuration to audit")
	}

	if <-done {
		t.Error("the refused reload was reported as applied")
	}

	if len(reporter.causes) != 1 || !errors.Is(reporter.causes[0], errBelowFloor) {
		t.Errorf("reported %v, want one refusal below the floor", reporter.causes)
	}

	if text := rendered(t, cfg.metrics); !strings.Contains(text, `g0efilter_policy_reloads_total{result="failure"} 1`) {
		t.Errorf("the refused reload was not counted:\n%s", text)
	}
}

func allowByDefault() *policy.Policy {
	return &policy.Policy{DefaultAction: policy.DefaultActionAllow}
}
