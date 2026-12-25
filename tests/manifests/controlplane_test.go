package manifests_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const controllerChart = "g0efilter-controller"

func controllerTemplate(t *testing.T, args ...string) map[string]map[string]any {
	t.Helper()

	return byKind(t, controllerDocs(t, args...))
}

func controllerDocs(t *testing.T, args ...string) []map[string]any {
	t.Helper()

	base := make([]string, 0, 5+len(args))
	base = append(base, "template", "g0efilter", repoPath("deploy", "helm", controllerChart),
		"--namespace", "g0efilter-system")

	return decodeDocs(t, run(t, "helm", append(base, args...)...))
}

// The chart installs the same control plane as deploy/webhook. A difference means an
// operator gets different admission behavior depending on how they installed it.
func TestControllerChartMatchesTheWebhookOverlay(t *testing.T) {
	t.Parallel()

	fromHelm := controllerTemplate(t)
	fromKustomize := byKind(t, decodeDocs(t, renderKustomize(t, repoPath("deploy", "webhook"))))

	helmWebhook := webhookEntry(t, fromHelm["MutatingWebhookConfiguration"])
	kzWebhook := webhookEntry(t, fromKustomize["MutatingWebhookConfiguration"])

	for _, key := range []string{"failurePolicy", "timeoutSeconds", "sideEffects", "rules", "objectSelector"} {
		if normalise(t, helmWebhook[key]) != normalise(t, kzWebhook[key]) {
			t.Errorf("webhook %s differs:\nhelm:      %s\nkustomize: %s",
				key, normalise(t, helmWebhook[key]), normalise(t, kzWebhook[key]))
		}
	}

	if got := child(t, child(t, helmWebhook, "clientConfig"), "service")["path"]; got != "/inject-sidecar" {
		t.Errorf("the chart posts admission to %v", got)
	}
}

// The webhook must not watch the namespace its own control plane runs in, or a
// failing webhook could stop the controller being rescheduled.
func TestControllerChartExcludesItsOwnNamespace(t *testing.T) {
	t.Parallel()

	entry := webhookEntry(t, controllerTemplate(t)["MutatingWebhookConfiguration"])
	selector := child(t, entry, "namespaceSelector")

	var excluded []any

	for _, raw := range list(t, selector, "matchExpressions") {
		expression, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("unexpected match expression %T", raw)
		}

		if expression["key"] == "kubernetes.io/metadata.name" && expression["operator"] == "NotIn" {
			excluded = expression["values"].([]any) //nolint:forcetypeassert // asserted below
		}
	}

	if excluded == nil {
		t.Fatal("the chart excludes no namespace by name")
	}

	for _, want := range []string{"g0efilter-system", "kube-system"} {
		found := false

		for _, got := range excluded {
			if got == want {
				found = true
			}
		}

		if !found {
			t.Errorf("%s is not excluded: %v", want, excluded)
		}
	}
}

func TestControllerFullnameOverrideReachesWebhookRuntimeAndRBAC(t *testing.T) {
	t.Parallel()

	docs := controllerDocs(t, "--set", "fullnameOverride=custom")
	rendered := byKind(t, docs)
	container := containerNamed(t, list(t, podSpec(t, rendered["Deployment"]), "containers"), "controller")
	args := list(t, container, "args")

	for _, want := range []string{
		"--webhook-cert-secret=custom-webhook-cert",
		"--webhook-service-name=custom-webhook",
		"--webhook-config-name=custom-sidecar-injector",
	} {
		found := false

		for _, arg := range args {
			if arg == want {
				found = true
			}
		}

		if !found {
			t.Errorf("controller args omit %q: %v", want, args)
		}
	}

	certRole, ok := findObject(docs, "ClusterRole", "custom-webhook-certificates")
	if !ok {
		t.Fatal("the renamed release has no certificate ClusterRole")
	}

	for _, raw := range list(t, certRole, "rules") {
		rule, ok := raw.(map[string]any)
		if !ok {
			continue
		}

		if normalise(t, rule["resources"]) == `["mutatingwebhookconfigurations"]` &&
			normalise(t, rule["resourceNames"]) != `["custom-sidecar-injector"]` {
			t.Errorf("webhook resourceNames = %v", rule["resourceNames"])
		}
	}
}

func TestControllerChartSelfSignedCertificateRBAC(t *testing.T) {
	t.Parallel()

	selfSigned := controllerDocs(t)
	for _, kind := range []string{"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"} {
		if _, ok := findObject(selfSigned, kind, "g0efilter-controller-webhook-certificates"); !ok {
			t.Errorf("self-signed mode renders no certificate %s", kind)
		}
	}
}

func TestControllerChartCertManagerHasNoControllerCertificateRBAC(t *testing.T) {
	t.Parallel()

	external := controllerDocs(t, "--set", "webhook.certificate.source=cert-manager")
	for _, kind := range []string{"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"} {
		if _, ok := findObject(external, kind, "g0efilter-controller-webhook-certificates"); ok {
			t.Errorf("cert-manager mode retained the self-signed %s", kind)
		}
	}
}

func TestControllerChartWebhookNetworkPolicyIsDisabledByDefault(t *testing.T) {
	t.Parallel()

	defaults := controllerTemplate(t)
	if _, ok := defaults["NetworkPolicy"]; ok {
		t.Fatal("the cluster-specific NetworkPolicy was enabled without API-server CIDRs")
	}
}

func TestControllerChartWebhookNetworkPolicyRequiresAPIServerCIDRs(t *testing.T) {
	t.Parallel()

	out := runHelmExpectingFailure(t,
		"template", "g0efilter", repoPath("deploy", "helm", controllerChart),
		"--namespace", "g0efilter-system",
		"--set", "networkPolicy.enabled=true")
	if !strings.Contains(out, "networkPolicy.apiServerCIDRs must contain at least one") {
		t.Errorf("unexpected validation error:\n%s", out)
	}
}

func TestControllerChartWebhookNetworkPolicy(t *testing.T) {
	t.Parallel()

	rendered := controllerTemplate(t,
		"--set", "networkPolicy.enabled=true",
		"--set", "networkPolicy.apiServerCIDRs[0]=10.0.0.0/8")

	policy, ok := rendered["NetworkPolicy"]
	if !ok {
		t.Fatal("networkPolicy.enabled rendered no NetworkPolicy")
	}

	ingress := normalise(t, child(t, policy, "spec")["ingress"])
	for _, want := range []string{"10.0.0.0/8", "9443", "8081"} {
		if !strings.Contains(ingress, want) {
			t.Errorf("NetworkPolicy ingress is missing %q:\n%s", want, ingress)
		}
	}

	if strings.Contains(ingress, "8080") {
		t.Errorf("disabled controller metrics are exposed by the NetworkPolicy:\n%s", ingress)
	}
}

func TestControllerServiceMonitorOmitsEmptyInterval(t *testing.T) {
	t.Parallel()

	rendered := controllerTemplate(t,
		"--set", "metrics.service.enabled=true",
		"--set", "metrics.serviceMonitor.enabled=true",
		"--set", "metrics.serviceMonitor.interval=")
	endpoints := list(t, child(t, rendered["ServiceMonitor"], "spec"), "endpoints")
	endpoint := endpoints[0].(map[string]any) //nolint:forcetypeassert // decoded YAML shape

	if _, ok := endpoint["interval"]; ok {
		t.Errorf("empty interval rendered as %v", endpoint["interval"])
	}
}

func webhookEntry(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()

	if doc == nil {
		t.Fatal("no MutatingWebhookConfiguration was rendered")
	}

	webhooks := list(t, doc, "webhooks")
	if len(webhooks) != 1 {
		t.Fatalf("%d webhooks declared, want 1", len(webhooks))
	}

	entry, ok := webhooks[0].(map[string]any)
	if !ok {
		t.Fatalf("unexpected webhook entry %T", webhooks[0])
	}

	return entry
}

// The chart's ClusterRole is hand-written, while deploy/controller/role.yaml is
// generated from the controller's kubebuilder markers. A drift would give the chart
// install too few - or too many - permissions.
func TestControllerChartRBACMatchesTheGeneratedRole(t *testing.T) {
	t.Parallel()

	fromHelm := controllerTemplate(t)

	raw, err := os.ReadFile(repoPath("deploy", "controller", "role.yaml"))
	if err != nil {
		t.Fatalf("read the generated role: %v", err)
	}

	generated := decodeDocs(t, raw)
	if len(generated) != 1 {
		t.Fatalf("deploy/controller/role.yaml holds %d documents, want 1", len(generated))
	}

	want := normalise(t, generated[0]["rules"])
	got := normalise(t, fromHelm["ClusterRole"]["rules"])

	if got != want {
		t.Errorf("the chart's ClusterRole rules differ from the generated role:\nchart:     %s\ngenerated: %s",
			got, want)
	}
}

// chartCRDsByName re-reads the rendered CRDs keyed by name, because byKind collapses
// the two of them onto one key.
func chartCRDsByName(t *testing.T) map[string]map[string]any {
	t.Helper()

	byName := map[string]map[string]any{}

	for _, doc := range decodeDocs(t, run(t, "helm", "template", "g0efilter",
		repoPath("deploy", "helm", controllerChart), "--namespace", "g0efilter-system")) {
		if doc["kind"] != "CustomResourceDefinition" {
			continue
		}

		name, ok := child(t, doc, "metadata")["name"].(string)
		if !ok {
			t.Fatal("a rendered CRD has no name")
		}

		byName[name] = doc
	}

	return byName
}

func assertCRDMatches(t *testing.T, chartCRD, source map[string]any, name string) {
	t.Helper()

	if normalise(t, chartCRD["spec"]) != normalise(t, source["spec"]) {
		t.Errorf("%s differs between the chart and deploy/crds; run scripts/gen-controller.sh", name)
	}

	// Deleting a CRD deletes every policy it holds, so uninstall must not.
	policy, ok := child(t, chartCRD, "metadata")["annotations"].(map[string]any)
	if !ok || policy["helm.sh/resource-policy"] != "keep" {
		t.Errorf("%s is not annotated helm.sh/resource-policy: keep", name)
	}
}

// The chart's CRD templates are generated from deploy/crds, so a regenerated CRD that
// was not propagated to the chart would install an older schema.
func TestControllerChartCRDsMatchDeployCRDs(t *testing.T) {
	t.Parallel()

	crds, err := filepath.Glob(repoPath("deploy", "crds", "*.yaml"))
	if err != nil || len(crds) == 0 {
		t.Fatalf("glob deploy/crds: %v", err)
	}

	byName := chartCRDsByName(t)

	if len(byName) != len(crds) {
		t.Fatalf("the chart renders %d CRDs, deploy/crds holds %d", len(byName), len(crds))
	}

	for _, path := range crds {
		raw, err := os.ReadFile(path) //nolint:gosec // a fixed repository path
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}

		source := decodeDocs(t, raw)[0]
		name, _ := child(t, source, "metadata")["name"].(string)

		chartCRD, ok := byName[name]
		if !ok {
			t.Errorf("the chart does not install %s", name)

			continue
		}

		assertCRDMatches(t, chartCRD, source, name)
	}
}

func TestControllerChartCanSkipCRDs(t *testing.T) {
	t.Parallel()

	rendered := controllerTemplate(t, "--set", "crds.install=false")

	if _, ok := rendered["CustomResourceDefinition"]; ok {
		t.Error("crds.install=false still installed the CRDs")
	}

	// Everything else must still be there.
	for _, kind := range []string{"Deployment", "ClusterRole", "MutatingWebhookConfiguration"} {
		if _, ok := rendered[kind]; !ok {
			t.Errorf("%s was dropped along with the CRDs", kind)
		}
	}
}

// Without the webhook the chart is a plain controller: it renders policies into
// ConfigMaps and injects nothing.
func TestControllerChartCanRunWithoutTheWebhook(t *testing.T) {
	t.Parallel()

	rendered := controllerTemplate(t, "--set", "webhook.enabled=false")

	for _, kind := range []string{"MutatingWebhookConfiguration", "Service"} {
		if _, ok := rendered[kind]; ok {
			t.Errorf("%s was rendered with the webhook disabled", kind)
		}
	}

	container := containerNamed(t, list(t, podSpec(t, rendered["Deployment"]), "containers"), "controller")
	for _, arg := range list(t, container, "args") {
		if arg == "--webhook" {
			t.Error("the controller is still started with --webhook")
		}
	}
}

func TestControllerTopologySelectorTracksFullnameOverride(t *testing.T) {
	t.Parallel()

	pod := podSpec(t, controllerTemplate(t, "--set", "fullnameOverride=custom")["Deployment"])
	constraints := list(t, pod, "topologySpreadConstraints")

	constraint, ok := constraints[0].(map[string]any)
	if !ok {
		t.Fatalf("unexpected topology constraint %T", constraints[0])
	}

	labels := child(t, child(t, constraint, "labelSelector"), "matchLabels")
	if got := labels["app.kubernetes.io/name"]; got != "custom" {
		t.Errorf("topology selector name = %v, want custom", got)
	}
}

// The webhook fails closed, so a drain that took every replica would stop pod creation.
func TestADrainAlwaysLeavesAControllerReplicaServing(t *testing.T) {
	t.Parallel()

	fromChart := controllerTemplate(t)["PodDisruptionBudget"]
	fromKustomize := byKind(t, decodeDocs(t, renderKustomize(t, repoPath("deploy", "controller"))))["PodDisruptionBudget"]

	for name, budget := range map[string]map[string]any{"chart": fromChart, "Kustomize": fromKustomize} {
		if budget == nil || child(t, budget, "spec")["minAvailable"] == nil {
			t.Errorf("the %s install keeps no replica through a drain: %v", name, budget)
		}
	}

	if budget, found := controllerTemplate(t, "--set", "replicaCount=1")["PodDisruptionBudget"]; found {
		t.Errorf("a single replica has a budget, which would block every drain: %v", budget)
	}
}
