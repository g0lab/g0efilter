//nolint:testpackage // Need access to internal implementation details
package controller

import (
	"testing"

	"github.com/g0lab/g0efilter/controller/internal/webhook"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestACachedPodIsJudgedAsTheWholePodWouldBe(t *testing.T) {
	t.Parallel()

	policy := selectedPolicy()

	outdated := currentPod(t, policy, true)
	outdated.Annotations[webhook.StartupRevisionAnnotation] = "runtime-v1:other"

	for name, pod := range map[string]*corev1.Pod{
		"current":           currentPod(t, policy, true),
		"not ready":         currentPod(t, policy, false),
		"from another spec": outdated,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			pod.Spec.Containers = []corev1.Container{{Name: "app", Image: "app:1"}}

			trimmed, err := trimPod(pod.DeepCopy())
			if err != nil {
				t.Fatalf("trimPod() = %v", err)
			}

			cached, _ := trimmed.(*corev1.Pod)
			if len(cached.Spec.Containers) != 0 {
				t.Error("the cache keeps the pod's spec, which nothing reads")
			}

			if got, want := podCounts(t, cached), podCounts(t, pod); got != want {
				t.Errorf("the cached pod counts as %+v, the whole pod as %+v", got, want)
			}
		})
	}
}

type counts struct{ selected, outOfDate int32 }

// podCounts is what a policy reports when pod is the only one in its namespace.
func podCounts(t *testing.T, pod *corev1.Pod) counts {
	t.Helper()

	policy := selectedPolicy()
	r, c := newReconciler(t, namespace(nil), policy, pod)

	reconcile(t, r, policy.Name)

	status := getPolicy(t, c, policy.Name).Status

	return counts{selected: status.SelectedPods, outOfDate: status.OutOfDatePods}
}

func TestOnlyConfigMapsAPolicyMayOwnAreCachedWithTheirData(t *testing.T) {
	t.Parallel()

	for name, kept := range map[string]bool{ConfigMapNameFor("web"): true, "someone-elses": false} {
		trimmed, err := trimConfigMap(&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNS},
			Data:       map[string]string{PolicyKey: "allowlist: {}"},
		})
		if err != nil {
			t.Fatalf("trimConfigMap() = %v", err)
		}

		cached, _ := trimmed.(*corev1.ConfigMap)
		if cached.Name != name || (len(cached.Data) > 0) != kept {
			t.Errorf("ConfigMap %s is cached as %q with data %v, want its data kept: %v",
				name, client.ObjectKeyFromObject(cached), cached.Data, kept)
		}
	}
}
