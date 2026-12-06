package e2e_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

const (
	mandatoryNamespace = "required"
	// The build under test, tagged as a release above any minimum the policy requires,
	// since a mandatory namespace admits only a sidecar whose tag names its release.
	mandatorySidecarImage = "docker.io/g0lab/g0efilter:v999.0.0"
)

// mandatoryNamespaceAdmitsAnInjectedPod installs deploy/mandatory and returns a pod
// filtered there, sharing its processes: allowed while nothing can trace the sidecar.
func mandatoryNamespaceAdmitsAnInjectedPod(t *testing.T, cluster *harness.K3sCluster) string {
	t.Helper()

	cluster.ApplyKustomize(t, harness.RepoPath("deploy", "mandatory"))
	cluster.ApplyManifest(t, fmt.Sprintf(`
apiVersion: v1
kind: Namespace
metadata:
  name: %[1]s
  labels:
    pod-security.kubernetes.io/enforce: privileged
    g0efilter.g0lab.com/inject: enabled
    g0efilter.g0lab.com/mandatory: 'true'
---
apiVersion: g0efilter.g0lab.com/v1alpha1
kind: EgressPolicy
metadata:
  name: web
  namespace: %[1]s
spec:
  podSelector:
    matchLabels:
      app: web
  sidecar:
    image: %[3]s
  egress:
    - name: cluster-dns
      to:
        - networks: ['%[2]s']
    - name: allowed-site
      to:
        - domainNames: ['probe.g0lab.com']
`, mandatoryNamespace, clusterDNS, mandatorySidecarImage))

	cluster.WaitForConfigMapContains(t, mandatoryNamespace, "g0efilter-web", "policy.yaml", "probe.g0lab.com")
	cluster.Kubectl(t, "wait", "--for=condition=Ready", "-n", mandatoryNamespace,
		"egresspolicy/web", "--timeout=3m")

	// The API server loads a new policy asynchronously; an opted-out pod never
	// reaches the webhook, so only the policy refuses it.
	harness.Eventually(t, 2*time.Minute, time.Second, func() (bool, string) {
		out, err := cluster.TryApplyManifest(t, mandatoryPod("opted-out-label", `
  labels:
    app: probe
    g0efilter.g0lab.com/inject: 'false'`, ""))
		if err == nil {
			// Admitted before the policy loaded: remove it, or the next apply changes nothing.
			_, _ = cluster.TryKubectl("delete", "-n", mandatoryNamespace, "pod", "opted-out-label", "--now")
		}

		return err != nil && strings.Contains(out, "g0efilter:"), "the admission policy is not refusing yet: " + out
	})

	cluster.ApplyManifest(t, mandatoryPod("filtered", `
  labels:
    app: web`, `
  shareProcessNamespace: true`))

	pod := cluster.WaitForPodReady(t, mandatoryNamespace, "app=web")
	cluster.WaitForPodLog(t, mandatoryNamespace, pod, "g0efilter", "startup.ready")

	return pod
}

// Where filtering is mandatory, the sidecar carries a floor no later policy can lower,
// and admission refuses a policy asking for audit.
func mandatoryEnforcementCannotDropToAudit(t *testing.T, cluster *harness.K3sCluster, pod string) {
	t.Helper()

	floor := cluster.Get(t, mandatoryNamespace, "pod", pod,
		"{.spec.initContainers[?(@.name=='g0efilter')].env[?(@.name=='ENFORCE_FLOOR')].value}")
	if strings.TrimSpace(floor) != "block" {
		t.Errorf("the injected sidecar's ENFORCE_FLOOR is %q, want block", floor)
	}

	out, err := cluster.TryKubectl("patch", "-n", mandatoryNamespace, "egresspolicy", "web",
		"--type=merge", `-p={"spec":{"sidecar":{"enforcement":"audit"}}}`)
	if err == nil {
		t.Errorf("an audit EgressPolicy was admitted where filtering is mandatory: %s", out)
	}

	if enforcement := cluster.Get(t, mandatoryNamespace, "egresspolicy", "web",
		"{.spec.sidecar.enforcement}"); strings.TrimSpace(enforcement) == "audit" {
		t.Error("the mandatory namespace's EgressPolicy now asks for audit")
	}
}

// mandatoryPod is a pod in the mandatory namespace; metadata and spec are indented
// YAML appended to each block.
func mandatoryPod(name, metadata, spec string) string {
	return fmt.Sprintf(`
apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: %s%s
spec:%s
  containers:
    - name: app
      image: `+harness.TesterImage+`
      command: ['sleep', 'infinity']
`, name, mandatoryNamespace, metadata, spec)
}

// Each is refused by the webhook, which runs first, or else by the policy, which
// checks the pod the webhook made.
func mandatoryRefusesPodsThatSkipOrBypassTheFilter(t *testing.T, cluster *harness.K3sCluster) {
	t.Helper()

	cases := []struct {
		name, metadata, spec, want string
	}{
		{"opted-out", `
  labels:
    app: web
  annotations:
    g0efilter.g0lab.com/inject: 'false'`, "", "requires filtering"},
		{"own-sidecar", `
  labels:
    app: web`, `
  initContainers:
    - name: g0efilter
      image: ` + mandatorySidecarImage + `
      restartPolicy: Always`, "requires filtering"},
		{"unselected", `
  labels:
    app: other`, "", "requires filtering"},
		{"privileged", `
  labels:
    app: web`, `
  initContainers:
    - name: setup
      image: ` + harness.TesterImage + `
      command: ['true']
      securityContext:
        privileged: true`, "cannot filter this pod"},
		{"raw-sockets", `
  labels:
    app: web`, `
  initContainers:
    - name: setup
      image: ` + harness.TesterImage + `
      command: ['true']
      securityContext:
        capabilities:
          add: ['NET_RAW']`, "cannot filter this pod"},
		{"tracer", `
  labels:
    app: web`, `
  shareProcessNamespace: true
  initContainers:
    - name: setup
      image: ` + harness.TesterImage + `
      command: ['true']
      securityContext:
        capabilities:
          add: ['SYS_PTRACE']`, "could trace the g0efilter sidecar"},
		// The webhook injects this one; only the policy sees the host mount.
		{"host-mount", `
  labels:
    app: web`, `
  volumes:
    - name: host
      hostPath:
        path: /`, "hostPath volume"},
	}

	for _, tc := range cases {
		out, err := cluster.TryApplyManifest(t, mandatoryPod(tc.name, tc.metadata, tc.spec))
		if err == nil {
			t.Errorf("%s: admitted in a mandatory namespace:\n%s", tc.name, out)

			continue
		}

		if !strings.Contains(out, tc.want) {
			t.Errorf("%s: the refusal does not say %q:\n%s", tc.name, tc.want, out)
		}
	}
}

// kubectl debug's general profile adds SYS_PTRACE, which in a pod sharing its
// processes could trace the agent.
func mandatoryRefusesAGeneralDebugContainer(t *testing.T, cluster *harness.K3sCluster, pod string) {
	t.Helper()

	out, err := cluster.TryKubectl("debug", "-n", mandatoryNamespace, pod, "--profile=general",
		"--image="+harness.TesterImage, "-c", "tracer", "--", "sleep", "300")
	if err == nil {
		t.Fatalf("a general-profile debug container was admitted to a pod sharing its processes: %s", out)
	}

	if !strings.Contains(out, "could trace the g0efilter sidecar") {
		t.Errorf("the refusal does not say why: %s", out)
	}
}
