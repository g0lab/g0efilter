package manifests_test

import (
	"slices"
	"strings"
	"testing"
)

// collapseSpace makes folded and flow YAML compare equal: CEL ignores the difference.
func collapseSpace(value any) any {
	switch typed := value.(type) {
	case string:
		return strings.Join(strings.Fields(typed), " ")
	case []any:
		out := make([]any, len(typed))
		for idx, item := range typed {
			out[idx] = collapseSpace(item)
		}

		return out
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			out[key] = collapseSpace(item)
		}

		return out
	default:
		return value
	}
}

// stringsIn lists every string in value, whitespace collapsed.
func stringsIn(value any) []string {
	switch typed := collapseSpace(value).(type) {
	case string:
		return []string{typed}
	case []any:
		var out []string
		for _, item := range typed {
			out = append(out, stringsIn(item)...)
		}

		return out
	case map[string]any:
		var out []string
		for _, item := range typed {
			out = append(out, stringsIn(item)...)
		}

		return out
	default:
		return nil
	}
}

// The chart and deploy/mandatory install the same policy; the controller's tests
// hold deploy/mandatory to the webhook.
func TestControllerChartRendersTheMandatoryPolicyOfTheKustomizeManifest(t *testing.T) {
	t.Parallel()

	fromHelm := controllerTemplate(t, "--set", "mandatory.enabled=true")
	fromKustomize := byKind(t, decodeDocs(t, renderKustomize(t, repoPath("deploy", "mandatory"))))

	for _, kind := range []string{"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"} {
		helmDoc, ok := fromHelm[kind]
		if !ok {
			t.Fatalf("the chart renders no %s", kind)
		}

		kzDoc, ok := fromKustomize[kind]
		if !ok {
			t.Fatalf("deploy/mandatory renders no %s", kind)
		}

		helmSpec, kzSpec := normalise(t, collapseSpace(helmDoc["spec"])), normalise(t, collapseSpace(kzDoc["spec"]))
		if helmSpec != kzSpec {
			t.Errorf("%s spec differs:\nhelm:\n%s\nkustomize:\n%s", kind, helmSpec, kzSpec)
		}
	}
}

func TestControllerChartLeavesMandatoryFilteringOffByDefault(t *testing.T) {
	t.Parallel()

	for _, doc := range controllerDocs(t) {
		if kind, _ := doc["kind"].(string); strings.HasPrefix(kind, "ValidatingAdmissionPolicy") {
			t.Errorf("the default install renders a %s", kind)
		}
	}
}

// A mandatory namespace accepts only the webhook's sidecar, from the listed images,
// and must never catch a namespace the webhook skips.
func TestControllerChartMandatoryPolicyFollowsTheWebhookSettings(t *testing.T) {
	t.Parallel()

	docs := controllerTemplate(t, "--set", "mandatory.enabled=true", "--namespace", "filters",
		"--set", "mandatory.allowedImages={registry.example.com/g0efilter,docker.io/g0lab/g0efilter}",
		"--set", "webhook.namespaceLabel=example.com/filter", "--set", "webhook.namespaceLabelValue=on")

	rendered := strings.Join(stringsIn(docs["ValidatingAdmissionPolicy"]), "\n")
	for _, want := range []string{
		"['registry.example.com/g0efilter', 'docker.io/g0lab/g0efilter']",
		"[?'example.com/filter'].orValue('') == 'on'",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("the policy does not contain %q", want)
		}
	}

	selector := child(t, child(t, child(t, docs["ValidatingAdmissionPolicyBinding"], "spec"), "matchResources"),
		"namespaceSelector")

	var excluded []any

	for _, expression := range list(t, selector, "matchExpressions") {
		entry, _ := expression.(map[string]any)
		if entry["key"] == "kubernetes.io/metadata.name" && entry["operator"] == "NotIn" {
			excluded, _ = entry["values"].([]any)
		}
	}

	if !slices.Contains(excluded, any("filters")) || !slices.Contains(excluded, any("kube-system")) {
		t.Errorf("the binding does not exclude the release namespace and kube-system: %v", excluded)
	}
}

func TestControllerChartTakesAMandatorySidecarPinnedByReleaseAndDigest(t *testing.T) {
	t.Parallel()

	digest := "sha256:" + strings.Repeat("a", 64)
	image := "ghcr.io/g0lab/g0efilter:v1.2.3@" + digest
	docs := controllerTemplate(t, "--set", "mandatory.enabled=true", "--set", "sidecar.image="+image,
		"--set", "mandatory.allowedDigests={"+digest+"}")

	if rendered := strings.Join(stringsIn(docs["Deployment"]), "\n"); !strings.Contains(rendered, image) {
		t.Errorf("the controller is not told to inject %s", image)
	}

	policy := strings.Join(stringsIn(docs["ValidatingAdmissionPolicy"]), "\n")
	if !strings.Contains(policy, "['"+digest+"']") {
		t.Error("the policy does not list the allowed digest")
	}
}

// Without the webhook, or with it failing open, a pod could bring a sidecar of its
// own that no admission policy can tell from the injected one.
func TestControllerChartRefusesAMandatoryPolicyItCannotUphold(t *testing.T) {
	t.Parallel()

	chart := repoPath("deploy", "helm", controllerChart)

	tests := []struct {
		name, set, wantErr string
	}{
		{"webhook disabled", "webhook.enabled=false", "needs webhook.enabled"},
		{"webhook failing open", "webhook.failurePolicy=Ignore", "needs webhook.failurePolicy Fail"},
		{"a sidecar outside the allowed images", "sidecar.image=registry.example.com/g0efilter:v1.2.3", "must include"},
		{"a sidecar by a moving tag", "sidecar.image=docker.io/g0lab/g0efilter:latest", "tagged with its release"},
		{
			"a sidecar by digest alone",
			"sidecar.image=docker.io/g0lab/g0efilter@sha256:" + strings.Repeat("a", 64), "tagged with its release",
		},
		{"a sidecar from before the floor", "sidecar.image=docker.io/g0lab/g0efilter:v0.11.2", "v0.11.3 or later"},
		{
			"a version the policy cannot read",
			"sidecar.image=docker.io/g0lab/g0efilter:v1234567.0.0", "tagged with its release",
		},
		{
			"digests its own sidecar lacks",
			"mandatory.allowedDigests={sha256:" + strings.Repeat("a", 64) + "}", "pinned to one",
		},
		{"no allowed images", "mandatory.allowedImages=null", "allowedImages"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out := runHelmExpectingFailure(t, "template", "g0efilter", chart, "--set", "mandatory.enabled=true",
				"--set", tc.set)
			if !strings.Contains(out, tc.wantErr) {
				t.Errorf("error did not mention %q:\n%s", tc.wantErr, out)
			}
		})
	}
}
