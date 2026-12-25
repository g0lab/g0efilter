package webhook_test

import (
	"context"
	"encoding/json"
	"testing"

	jsonpatch "github.com/evanphx/json-patch/v5"
	"github.com/g0lab/g0efilter/controller/api/v1alpha1"
	g0webhook "github.com/g0lab/g0efilter/controller/internal/webhook"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

const futureField = "fieldFromALaterRelease"

// fromALaterRelease is subject as a newer API server sends it, with a field these
// types lack on the pod spec and on every container, valued by the container's name.
func fromALaterRelease(t *testing.T, subject *corev1.Pod) []byte {
	t.Helper()

	document := asMap(t, subject)

	spec, _ := document["spec"].(map[string]any)
	spec[futureField] = "pod"

	for _, list := range []string{"initContainers", "containers", "ephemeralContainers"} {
		containers, _ := spec[list].([]any)
		for _, entry := range containers {
			container, _ := entry.(map[string]any)
			container[futureField] = container["name"]
		}
	}

	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("marshal the pod: %v", err)
	}

	return raw
}

func asMap(t *testing.T, value any) map[string]any {
	t.Helper()

	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var document map[string]any

	err = json.Unmarshal(raw, &document)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	return document
}

// patchedSpec admits raw and returns the pod spec the API server would store.
func patchedSpec(t *testing.T, injector *g0webhook.Injector, request admissionv1.AdmissionRequest) map[string]any {
	t.Helper()

	response := injector.Handle(context.Background(), admission.Request{AdmissionRequest: request})
	if !response.Allowed {
		t.Fatalf("refused: %v", response.Result)
	}

	encoded, err := json.Marshal(response.Patches)
	if err != nil {
		t.Fatalf("marshal patches: %v", err)
	}

	patch, err := jsonpatch.DecodePatch(encoded)
	if err != nil {
		t.Fatalf("decode patches: %v", err)
	}

	out, err := patch.Apply(request.Object.Raw)
	if err != nil {
		t.Fatalf("apply patches: %v", err)
	}

	var document struct {
		Spec map[string]any `json:"spec"`
	}

	err = json.Unmarshal(out, &document)
	if err != nil {
		t.Fatalf("unmarshal the patched pod: %v", err)
	}

	return document.Spec
}

func assertFutureFieldsKept(t *testing.T, spec map[string]any, list string, want map[string]any) {
	t.Helper()

	if spec[futureField] != "pod" {
		t.Errorf("the pod spec lost a field from a later release")
	}

	containers, _ := spec[list].([]any)
	if len(containers) != len(want) {
		t.Fatalf("%s has %d entries, want %d", list, len(containers), len(want))
	}

	for _, entry := range containers {
		container, _ := entry.(map[string]any)

		name, _ := container["name"].(string)
		if container[futureField] != want[name] {
			t.Errorf("%s %q carries %v, want %v", list, name, container[futureField], want[name])
		}
	}
}

// Kubernetes may be newer than the controller's types. Dropping what they lack would
// silently undo a setting the pod's author made, such as a new securityContext field.
func TestInjectionKeepsPodFieldsFromALaterKubernetesRelease(t *testing.T) {
	t.Parallel()

	subject := pod(map[string]string{"app": "web"}, nil)
	subject.Spec.InitContainers = []corev1.Container{{Name: "first", Image: "a:1"}, {Name: "second", Image: "b:1"}}

	injector := newInjector(t, policy("web", map[string]string{"app": "web"}, v1alpha1.SidecarSpec{}))

	spec := patchedSpec(t, injector, admissionv1.AdmissionRequest{
		Namespace: testNS,
		Operation: admissionv1.Create,
		Object:    runtime.RawExtension{Raw: fromALaterRelease(t, subject)},
	})

	assertFutureFieldsKept(t, spec, "containers", map[string]any{"app": "app"})
	assertFutureFieldsKept(t, spec, "initContainers",
		map[string]any{g0webhook.ContainerName: nil, "first": "first", "second": "second"})
}

func TestHardeningADebugContainerKeepsPodFieldsFromALaterKubernetesRelease(t *testing.T) {
	t.Parallel()

	before := filteredPod()
	after := filteredPod(debugContainer("debugger", nil))

	spec := patchedSpec(t, newInjector(t), admissionv1.AdmissionRequest{
		Namespace:   testNS,
		Operation:   admissionv1.Update,
		SubResource: "ephemeralcontainers",
		Object:      runtime.RawExtension{Raw: fromALaterRelease(t, after)},
		OldObject:   runtime.RawExtension{Raw: fromALaterRelease(t, before)},
	})

	assertFutureFieldsKept(t, spec, "ephemeralContainers", map[string]any{"debugger": "debugger"})
}
