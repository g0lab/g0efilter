package webhook_test

import (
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
