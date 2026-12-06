package webhook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	admissionregv1 "k8s.io/api/admissionregistration/v1"
	"sigs.k8s.io/yaml"
)

type mandatoryManifest struct {
	policy  admissionregv1.ValidatingAdmissionPolicy
	binding admissionregv1.ValidatingAdmissionPolicyBinding
}

// readMandatoryManifest reads deploy/mandatory, which the Helm chart must render identically.
func readMandatoryManifest(t *testing.T) mandatoryManifest {
	t.Helper()

	path := filepath.Join("..", "..", "..", "deploy", "mandatory", "admission-policy.yaml")

	raw, err := os.ReadFile(path) //nolint:gosec // a fixed repository path
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	var manifest mandatoryManifest

	for doc := range strings.SplitSeq(string(raw), "\n---\n") {
		var meta struct {
			Kind string `json:"kind"`
		}

		err = yaml.Unmarshal([]byte(doc), &meta)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}

		switch meta.Kind {
		case "ValidatingAdmissionPolicy":
			err = yaml.UnmarshalStrict([]byte(doc), &manifest.policy)
		case "ValidatingAdmissionPolicyBinding":
			err = yaml.UnmarshalStrict([]byte(doc), &manifest.binding)
		}

		if err != nil {
			t.Fatalf("parse %s %s: %v", path, meta.Kind, err)
		}
	}

	return manifest
}

func (m mandatoryManifest) variable(t *testing.T, name string) string {
	t.Helper()

	for _, v := range m.policy.Spec.Variables {
		if v.Name == name {
			return v.Expression
		}
	}

	t.Fatalf("the admission policy has no %q variable", name)

	return ""
}

func (m mandatoryManifest) expressions() string {
	var all strings.Builder

	for _, v := range m.policy.Spec.Variables {
		all.WriteString(v.Expression)
	}

	for _, v := range m.policy.Spec.Validations {
		all.WriteString(v.Expression)
	}

	return all.String()
}

// The admission policy repeats in CEL what the webhook drops, so a change to
// either that is not made to both fails here.
func TestTheMandatoryPolicyDropsWhatTheWebhookDrops(t *testing.T) {
	t.Parallel()

	quoted := make([]string, 0, len(workloadDroppedCapabilities))
	for _, capability := range workloadDroppedCapabilities {
		quoted = append(quoted, "'"+string(capability)+"'")
	}

	got, want := readMandatoryManifest(t).variable(t, "dropped"), "["+strings.Join(quoted, ", ")+"]"
	if got != want {
		t.Errorf("the policy drops %s, the webhook %s", got, want)
	}
}

func TestTheMandatoryPolicyNamesWhatTheWebhookInjects(t *testing.T) {
	t.Parallel()

	manifest := readMandatoryManifest(t)

	repository, _, _ := strings.Cut(DefaultImage, ":v")
	if !strings.Contains(manifest.variable(t, "images"), "'"+repository+"'") {
		t.Errorf("the policy's images do not include the default sidecar's repository %s", repository)
	}

	for _, name := range []string{ContainerName, VolumeName, InjectAnnotation, FloorEnv} {
		if !strings.Contains(manifest.expressions(), "'"+name+"'") {
			t.Errorf("the policy never names %q", name)
		}
	}
}

func TestTheMandatoryBindingSelectsTheWebhooksMandatoryLabel(t *testing.T) {
	t.Parallel()

	manifest := readMandatoryManifest(t)

	if manifest.binding.Spec.PolicyName != manifest.policy.Name {
		t.Errorf("the binding names policy %q, not %q", manifest.binding.Spec.PolicyName, manifest.policy.Name)
	}

	selector := manifest.binding.Spec.MatchResources.NamespaceSelector
	if selector == nil || len(selector.MatchExpressions) == 0 ||
		selector.MatchExpressions[0].Key != MandatoryLabel ||
		strings.Join(selector.MatchExpressions[0].Values, ",") != "true" {
		t.Errorf("the binding does not select namespaces labeled %s=true: %+v", MandatoryLabel, selector)
	}
}
