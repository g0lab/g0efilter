package webhook_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/g0lab/g0efilter/controller/api/v1alpha1"
	g0webhook "github.com/g0lab/g0efilter/controller/internal/webhook"
	corev1 "k8s.io/api/core/v1"
)

// The admission policy sees only the final pod, so where filtering is mandatory
// the webhook refuses each pod it would otherwise leave as it is.
func TestAMandatoryNamespaceRefusesEveryPodTheWebhookWouldSkip(t *testing.T) {
	t.Parallel()

	tests := map[string]*corev1.Pod{
		"opted out": pod(map[string]string{"app": "web"}, map[string]string{g0webhook.InjectAnnotation: "false"}),
		"bringing its own sidecar": func() *corev1.Pod {
			subject := pod(map[string]string{"app": "web"}, nil)
			subject.Spec.InitContainers = []corev1.Container{{Name: g0webhook.ContainerName, Image: testImage}}

			return subject
		}(),
		"on the host network": func() *corev1.Pod {
			subject := pod(map[string]string{"app": "web"}, nil)
			subject.Spec.HostNetwork = true

			return subject
		}(),
		"selected by no policy": pod(map[string]string{"app": "other"}, nil),
	}

	for name, subject := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			selected := policy("web", map[string]string{"app": "web"}, v1alpha1.SidecarSpec{})

			response, _ := admit(t, newInjectorIn(t, map[string]string{g0webhook.MandatoryLabel: "true"}, selected), subject)
			if response.Allowed {
				t.Fatal("the pod was admitted unfiltered")
			}

			if message := response.Result.Message; !strings.Contains(message, "requires filtering") {
				t.Errorf("message %q does not say why", message)
			}

			response, _ = admit(t, newInjectorIn(t, map[string]string{g0webhook.MandatoryLabel: "false"}, selected), subject)
			if !response.Allowed || len(response.Patches) != 0 {
				t.Errorf("outside a mandatory namespace the pod was not left alone: %v", response.Result)
			}
		})
	}
}

func TestAMandatoryNamespaceStillInjectsASelectedPod(t *testing.T) {
	t.Parallel()

	injector := newInjectorIn(t, map[string]string{g0webhook.MandatoryLabel: "true"},
		policy("web", map[string]string{"app": "web"}, v1alpha1.SidecarSpec{}))

	response, patched := admit(t, injector, pod(map[string]string{"app": "web"}, nil))
	if patched == nil {
		t.Fatalf("the pod was not injected: %v", response.Result)
	}

	if names := patched.Spec.InitContainers; len(names) == 0 || names[0].Name != g0webhook.ContainerName {
		t.Errorf("the sidecar is not the first init container: %v", names)
	}
}

// SECURITY: where filtering is mandatory, traffic no rule allows is blocked, so a
// policy there may not ask for audit; elsewhere it may.
func TestAuditIsRefusedOnlyWhereFilteringIsMandatory(t *testing.T) {
	t.Parallel()

	mandatory := map[string]string{g0webhook.MandatoryLabel: "true"}

	for name, tc := range map[string]struct {
		labels      map[string]string
		enforcement string
		refused     bool
	}{
		"audit where filtering is mandatory": {mandatory, "audit", true},
		"block where filtering is mandatory": {mandatory, "block", false},
		"the default where it is mandatory":  {mandatory, "", false},
		"audit elsewhere":                    {nil, "audit", false},
		"audit under another label value":    {map[string]string{g0webhook.MandatoryLabel: "false"}, "audit", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := g0webhook.CheckMandatoryEnforcement(tc.labels, v1alpha1.SidecarSpec{Enforcement: tc.enforcement})
			if refused := errors.Is(err, g0webhook.ErrAuditWhereFilteringIsMandatory); refused != tc.refused {
				t.Errorf("CheckMandatoryEnforcement() = %v, want refused %v", err, tc.refused)
			}
		})
	}
}

// The floor is what holds a running pod to block after admission, so a mandatory
// namespace's sidecar carries it and no other sidecar does.
func TestOnlyAMandatoryNamespacesSidecarCarriesTheEnforcementFloor(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		labels map[string]string
		want   string
	}{
		"mandatory": {map[string]string{g0webhook.MandatoryLabel: "true"}, g0webhook.EnforcementBlock},
		"optional":  {nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			injector := newInjectorIn(t, tc.labels, policy("web", map[string]string{"app": "web"}, v1alpha1.SidecarSpec{}))

			response, patched := admit(t, injector, pod(map[string]string{"app": "web"}, nil))
			if patched == nil {
				t.Fatalf("the pod was not injected: %v", response.Result)
			}

			got := ""

			for _, e := range patched.Spec.InitContainers[0].Env {
				if e.Name == g0webhook.FloorEnv {
					got = e.Value
				}
			}

			if got != tc.want {
				t.Errorf("%s = %q, want %q", g0webhook.FloorEnv, got, tc.want)
			}
		})
	}
}

func TestAMandatoryNamespaceRefusesToInjectAnAuditPolicy(t *testing.T) {
	t.Parallel()

	injector := newInjectorIn(t, map[string]string{g0webhook.MandatoryLabel: "true"},
		policy("web", map[string]string{"app": "web"}, v1alpha1.SidecarSpec{Enforcement: "audit"}))

	response, patched := admit(t, injector, pod(map[string]string{"app": "web"}, nil))
	if response.Allowed || patched != nil {
		t.Fatal("a pod was injected with an audit sidecar where filtering is mandatory")
	}

	if !strings.Contains(response.Result.Message, g0webhook.ErrAuditWhereFilteringIsMandatory.Error()) {
		t.Errorf("the refusal does not say why: %s", response.Result.Message)
	}
}
