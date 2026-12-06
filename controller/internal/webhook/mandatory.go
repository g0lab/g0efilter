package webhook

import (
	"errors"
	"fmt"

	"github.com/g0lab/g0efilter/controller/api/v1alpha1"
)

const (
	// FloorEnv names the agent's enforcement floor, which the webhook sets to
	// EnforcementBlock in a namespace that requires filtering.
	FloorEnv = "ENFORCE_FLOOR"

	// EnforcementBlock drops traffic no rule allows.
	EnforcementBlock = defaultEnforcement
)

// ErrAuditWhereFilteringIsMandatory means a policy asks for audit in a namespace
// that requires filtering, where traffic no rule allows must be blocked.
var ErrAuditWhereFilteringIsMandatory = errors.New("enforcement audit is refused where filtering is mandatory")

// RequiresFiltering reports whether a namespace's labels make filtering mandatory.
func RequiresFiltering(namespaceLabels map[string]string) bool {
	return namespaceLabels[MandatoryLabel] == "true"
}

// CheckMandatoryEnforcement is the one rule for enforcement in a namespace that
// requires filtering: the validator, the reconciler and the injector all apply it.
func CheckMandatoryEnforcement(namespaceLabels map[string]string, spec v1alpha1.SidecarSpec) error {
	if !RequiresFiltering(namespaceLabels) {
		return nil
	}

	if enforcement := or(spec.Enforcement, defaultEnforcement); enforcement != EnforcementBlock {
		return fmt.Errorf("%w: the namespace is labeled %s=true, so sidecar.enforcement must be %s, not %s",
			ErrAuditWhereFilteringIsMandatory, MandatoryLabel, EnforcementBlock, enforcement)
	}

	return nil
}
