//nolint:testpackage // Need access to internal implementation details
package controller

import (
	"testing"

	"github.com/g0lab/g0efilter/controller/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/event"
)

// A policy named web renders into g0efilter-web, which someone may already use.
func TestAPolicyNeverOverwritesAConfigMapThatIsNotItsOwn(t *testing.T) {
	t.Parallel()

	ours := map[string]string{managedByLabel: managedByValue, policyLabel: "web"}
	owner := func(uid types.UID) []metav1.OwnerReference {
		return []metav1.OwnerReference{{
			APIVersion: v1alpha1.GroupVersion.String(), Kind: "EgressPolicy", Name: "web", UID: uid, Controller: new(true),
		}}
	}

	for name, tc := range map[string]struct {
		labels map[string]string
		owners []metav1.OwnerReference
		kept   bool
	}{
		"someone else's":                      {nil, nil, true},
		"another policy's":                    {ours, owner("another"), true},
		"its own, with its labels removed":    {nil, owner("web-uid"), false},
		"its own, restored without its owner": {ours, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			policy := egressPolicy("web", rule("apis", []string{"api.example.com"}, nil))
			policy.UID = "web-uid"

			r, c := newReconciler(t, namespace(nil), policy, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name: ConfigMapNameFor("web"), Namespace: testNS, Labels: tc.labels, OwnerReferences: tc.owners,
				},
				Data: map[string]string{"settings": "theirs"},
			})

			reconcile(t, r, "web")

			if kept := getConfigMap(t, c, ConfigMapNameFor("web")).Data["settings"] == "theirs"; kept != tc.kept {
				t.Errorf("the ConfigMap's data was kept: %v, want %v", kept, tc.kept)
			}

			status, reason := metav1.ConditionTrue, reasonRendered
			if tc.kept {
				status, reason = metav1.ConditionFalse, reasonConfigMapConflict
			}

			assertReadyCondition(t, getPolicy(t, c, "web"), status, reason)
		})
	}
}

func TestOnlyAPodChangeAPolicyReportsWakesTheController(t *testing.T) {
	t.Parallel()

	policy := selectedPolicy()

	for name, tc := range map[string]struct {
		change func(*corev1.Pod)
		wakes  bool
	}{
		"a new resource version": {func(p *corev1.Pod) { p.ResourceVersion = "2" }, false},
		"its labels":             {func(p *corev1.Pod) { p.Labels["app"] = "other" }, true},
		"its phase":              {func(p *corev1.Pod) { p.Status.Phase = corev1.PodSucceeded }, true},
		"its sidecar's readiness": {
			func(p *corev1.Pod) { p.Status.InitContainerStatuses[0].Ready = false }, true,
		},
		"another container's status": {func(p *corev1.Pod) {
			p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", RestartCount: 3}}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before := currentPod(t, policy, true)
			after := before.DeepCopy()
			tc.change(after)

			cached := func(pod *corev1.Pod) *corev1.Pod {
				trimmed, err := trimPod(pod)
				if err != nil {
					t.Fatal(err)
				}

				kept, _ := trimmed.(*corev1.Pod)

				return kept
			}

			got := podChanged(event.UpdateEvent{ObjectOld: cached(before), ObjectNew: cached(after)})
			if got != tc.wakes {
				t.Errorf("podChanged = %v, want %v", got, tc.wakes)
			}
		})
	}
}
