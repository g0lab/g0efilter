package manifests_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The render-time integrations cannot change the workload's own containers, so the
// examples the docs point to must show them dropping what could bypass the filter.
func TestExampleWorkloadsDropTheCapabilitiesThatBypassTheFilter(t *testing.T) {
	t.Parallel()

	rendered := map[string][]byte{
		"examples/kubernetes": renderKustomize(t, filepath.Join("..", "..", "examples", "kubernetes")),
		"examples/helm/demo": run(t, "helm", "template", "release",
			localHelmChart(t, repoPath("examples", "helm", "demo"))),
	}

	for example, raw := range rendered {
		pod := podSpec(t, byKind(t, decodeDocs(t, raw))["Deployment"])

		for _, key := range []string{"initContainers", "containers"} {
			entries, _ := pod[key].([]any)
			for _, entry := range entries {
				container, _ := entry.(map[string]any)
				if container["name"] == sidecarName {
					continue
				}

				if missing := undroppedBypassCapabilities(container); len(missing) > 0 {
					t.Errorf("%s: container %v keeps %v", example, container["name"], missing)
				}
			}
		}
	}
}

// undroppedBypassCapabilities lists which of NET_ADMIN and NET_RAW the container
// does not drop, reading names as the runtimes do.
func undroppedBypassCapabilities(container map[string]any) []string {
	security, _ := container["securityContext"].(map[string]any)
	capabilities, _ := security["capabilities"].(map[string]any)
	drops, _ := capabilities["drop"].([]any)

	dropped := make([]string, 0, len(drops))

	for _, drop := range drops {
		name, _ := drop.(string)
		dropped = append(dropped, strings.TrimPrefix(strings.ToUpper(name), "CAP_"))
	}

	if slices.Contains(dropped, "ALL") {
		return nil
	}

	var missing []string

	for _, capability := range []string{"NET_ADMIN", "NET_RAW"} {
		if !slices.Contains(dropped, capability) {
			missing = append(missing, capability)
		}
	}

	return missing
}
