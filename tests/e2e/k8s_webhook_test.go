package e2e_test

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

const webhookNamespace = "injected"

// The webhook is the only path where the sidecar is added by the cluster rather
// than by a manifest, so it is the only one that exercises the generated
// certificate, the published caBundle and admission itself.
func webhookInjectsIntoAPlainDeployment(t *testing.T, cluster *harness.K3sCluster) string {
	t.Helper()

	cluster.ApplyManifest(t, fmt.Sprintf(`
apiVersion: v1
kind: Namespace
metadata:
  name: %[1]s
  labels:
    pod-security.kubernetes.io/enforce: privileged
    g0efilter.g0lab.com/inject: enabled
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
    image: %[4]s
  egress:
    - name: cluster-dns
      to:
        - networks: ['%[2]s']
    - name: allowed-site
      to:
        - domainNames: ['probe.g0lab.com']
`, webhookNamespace, clusterDNS, kubernetesAPI, harness.AgentImage))

	cluster.WaitForConfigMapContains(t, webhookNamespace, "g0efilter-web", "policy.yaml", "probe.g0lab.com")
	cluster.Kubectl(t, "wait", "--for=condition=Ready", "-n", webhookNamespace,
		"egresspolicy/web", "--timeout=3m")

	// No sidecar, no policy volume: everything the pod needs is added at admission.
	cluster.ApplyManifest(t, fmt.Sprintf(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: %[1]s
spec:
  replicas: 1
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: app
          image: `+harness.TesterImage+`
          command: ['sh', '-c', 'sleep infinity']
`, webhookNamespace))

	pod := cluster.WaitForPodReady(t, webhookNamespace, "app=web")
	cluster.WaitForPodLog(t, webhookNamespace, pod, "g0efilter", "startup.ready")

	return pod
}

func webhookSidecarIsFirst(t *testing.T, cluster *harness.K3sCluster, pod string) {
	t.Helper()

	names := cluster.Get(t, webhookNamespace, "pod", pod, "{.spec.initContainers[*].name}")
	if !strings.HasPrefix(names, "g0efilter") {
		t.Errorf("init containers are %q; the webhook must inject the sidecar first", names)
	}

	from := cluster.Get(t, webhookNamespace, "pod", pod,
		"{.metadata.annotations.g0efilter\\.g0lab\\.com/injected-from}")
	if from != "web" {
		t.Errorf("injected-from = %q, want web", from)
	}
}

func webhookInjectedPodFilters(t *testing.T, cluster *harness.K3sCluster, pod string) {
	t.Helper()

	out, ok := cluster.CurlExternal(t, webhookNamespace, pod, "app", "https://probe.g0lab.com")
	if !ok {
		t.Errorf("an allowed destination was blocked: %s\n%s", out,
			cluster.PodLogs(t, webhookNamespace, pod, "g0efilter"))
	}

	out, ok = cluster.Exec(t, webhookNamespace, pod, "app",
		"curl", "-fsS", "-o", "/dev/null", "--max-time", "20", "https://denied.g0lab.com")
	if ok {
		t.Fatalf("a destination outside the policy was allowed: %s", out)
	}

	cluster.WaitForPodLog(t, webhookNamespace, pod, "g0efilter", "denied.g0lab.com")
}

// A pod no policy selects has to be admitted untouched, or the webhook would break
// every unrelated workload in an opted-in namespace.
func webhookLeavesUnselectedPodsAlone(t *testing.T, cluster *harness.K3sCluster) {
	t.Helper()

	cluster.ApplyManifest(t, fmt.Sprintf(`
apiVersion: v1
kind: Pod
metadata:
  name: unselected
  namespace: %s
  labels:
    app: other
spec:
  containers:
    - name: app
      image: `+harness.TesterImage+`
      command: ['sleep', '120']
`, webhookNamespace))

	cluster.WaitForPodReady(t, webhookNamespace, "app=other")

	names := cluster.Get(t, webhookNamespace, "pod", "unselected", "{.spec.initContainers[*].name}")
	if strings.TrimSpace(names) != "" {
		t.Errorf("an unselected pod was injected with %q", names)
	}
}

func webhookHonoursTheOptOut(t *testing.T, cluster *harness.K3sCluster) {
	t.Helper()

	cluster.ApplyManifest(t, fmt.Sprintf(`
apiVersion: v1
kind: Pod
metadata:
  name: opted-out
  namespace: %s
  labels:
    app: web
  annotations:
    g0efilter.g0lab.com/inject: 'false'
spec:
  containers:
    - name: app
      image: `+harness.TesterImage+`
      command: ['sleep', '120']
`, webhookNamespace))

	cluster.WaitForPodReady(t, webhookNamespace, "app=web,!pod-template-hash")

	names := cluster.Get(t, webhookNamespace, "pod", "opted-out", "{.spec.initContainers[*].name}")
	if strings.TrimSpace(names) != "" {
		t.Errorf("an opted-out pod was injected with %q", names)
	}
}

// bypassCapabilities are CAP_NET_ADMIN (12) and CAP_NET_RAW (13) as bits of the
// /proc/self/status capability masks.
const bypassCapabilities = 1<<12 | 1<<13

// assertNoBypassCapabilities reads the container's own effective and bounding sets:
// the kernel's view, whatever the runtime made of the pod spec.
func assertNoBypassCapabilities(t *testing.T, cluster *harness.K3sCluster, pod, container string) {
	t.Helper()

	status, ok := cluster.Exec(t, webhookNamespace, pod, container, "cat", "/proc/self/status")
	if !ok {
		t.Fatalf("read %s's capabilities: %s", container, status)
	}

	for _, field := range []string{"CapEff", "CapBnd"} {
		mask, found := capabilityMask(status, field)
		if !found {
			t.Fatalf("%s has no %s line:\n%s", container, field, status)
		}

		if mask&bypassCapabilities != 0 {
			t.Errorf("%s's %s is %#x, which keeps NET_ADMIN or NET_RAW", container, field, mask)
		}
	}
}

func capabilityMask(status, field string) (uint64, bool) {
	for line := range strings.SplitSeq(status, "\n") {
		value, found := strings.CutPrefix(line, field+":")
		if !found {
			continue
		}

		mask, err := strconv.ParseUint(strings.TrimSpace(value), 16, 64)

		return mask, err == nil
	}

	return 0, false
}

// The application container shares the sidecar's network namespace, so with
// NET_RAW it could forge DNS replies or set the bypass mark.
func webhookStripsBypassCapabilities(t *testing.T, cluster *harness.K3sCluster, pod string) {
	t.Helper()

	assertNoBypassCapabilities(t, cluster, pod, "app")
}

// containerd prefixes CAP_ itself, so a drop already spelt CAP_ALL may remove nothing;
// the plain drops the webhook adds must still leave the container without either.
func webhookHardensAPrefixedDrop(t *testing.T, cluster *harness.K3sCluster) {
	t.Helper()

	cluster.ApplyManifest(t, fmt.Sprintf(`
apiVersion: v1
kind: Pod
metadata:
  name: prefixed-drop
  namespace: %s
  labels:
    app: web
    case: prefixed-drop
spec:
  containers:
    - name: app
      image: `+harness.TesterImage+`
      command: ['sleep', 'infinity']
      securityContext:
        capabilities:
          drop: ['CAP_ALL']
    - name: other
      image: `+harness.TesterImage+`
      command: ['sleep', 'infinity']
      securityContext:
        capabilities:
          drop: ['CAP_NET_ADMIN', 'CAP_NET_RAW']
`, webhookNamespace))

	t.Cleanup(func() {
		_, _ = cluster.TryKubectl("delete", "pod", "-n", webhookNamespace, "prefixed-drop", "--wait=false")
	})

	cluster.WaitForPodReady(t, webhookNamespace, "case=prefixed-drop")

	for _, container := range []string{"app", "other"} {
		assertNoBypassCapabilities(t, cluster, "prefixed-drop", container)
	}
}

// The webhook gives the sidecar a memory limit; the agent sets Go's soft limit to three
// quarters of it, so it collects harder before the kernel would kill it.
func injectedSidecarSetsItsSoftMemoryLimit(t *testing.T, cluster *harness.K3sCluster, pod string) {
	t.Helper()

	shipped := harness.PackagedMemoryLimit(t)
	want := strconv.FormatInt(harness.MiB(shipped), 10) + "Mi"

	limit := cluster.Get(t, webhookNamespace, "pod", pod,
		"{.spec.initContainers[?(@.name=='g0efilter')].resources.limits.memory}")
	if strings.TrimSpace(limit) != want {
		t.Fatalf("the injected sidecar's memory limit is %q, want %s", limit, want)
	}

	cluster.WaitForPodLog(t, webhookNamespace, pod, "g0efilter", "soft_bytes="+strconv.FormatInt(shipped/4*3, 10))
}

func webhookRefusesAContainerThatAdds(t *testing.T, cluster *harness.K3sCluster, capability string) {
	t.Helper()

	out, err := cluster.TryApplyManifest(t, fmt.Sprintf(`
apiVersion: v1
kind: Pod
metadata:
  name: raw-sockets
  namespace: %s
  labels:
    app: web
spec:
  containers:
    - name: app
      image: `+harness.TesterImage+`
      command: ['sleep', '120']
      securityContext:
        capabilities:
          add: ['%s']
`, webhookNamespace, capability))
	if err == nil {
		t.Fatalf("a pod adding %s was admitted: %s", capability, out)
	}

	if !strings.Contains(out, "cannot filter this pod") {
		t.Errorf("the refusal does not say why: %s", out)
	}
}

// kubectl debug joins the pod's network namespace, so its container is hardened
// like the rest, and the netadmin profile, which hands the capabilities back, is refused.
func webhookHardensDebugContainers(t *testing.T, cluster *harness.K3sCluster, pod string) {
	t.Helper()

	out, err := cluster.TryKubectl("debug", "-n", webhookNamespace, pod, "--profile=netadmin",
		"--image="+harness.TesterImage, "-c", "netadmin", "--", "sleep", "300")
	if err == nil {
		t.Errorf("a netadmin debug container was admitted: %s", out)
	}

	cluster.Kubectl(t, "debug", "-n", webhookNamespace, pod, "--profile=general",
		"--image="+harness.TesterImage, "-c", "debugger", "--", "sleep", "300")

	harness.Eventually(t, 2*time.Minute, time.Second, func() (bool, string) {
		started := cluster.Get(t, webhookNamespace, "pod", pod,
			`{.status.ephemeralContainerStatuses[?(@.name=="debugger")].state.running.startedAt}`)

		return strings.TrimSpace(started) != "", "the debug container is not running yet"
	})

	assertNoBypassCapabilities(t, cluster, pod, "debugger")
}

// The controller issues its own certificate and publishes the CA; without both, the
// API server rejects every admission and pod creation stops.
func webhookPublishesItsCABundle(t *testing.T, cluster *harness.K3sCluster) {
	t.Helper()

	bundle := cluster.Kubectl(t, "get", "mutatingwebhookconfiguration",
		"g0efilter-sidecar-injector", "-o", "jsonpath={.webhooks[0].clientConfig.caBundle}")
	if strings.TrimSpace(bundle) == "" {
		t.Fatal("the controller did not publish a caBundle")
	}

	secret := cluster.Get(t, "g0efilter-system", "secret", "g0efilter-webhook-cert", "{.type}")
	if secret != "kubernetes.io/tls" { //nolint:gosec // a Secret type, not a credential
		t.Errorf("the certificate Secret is %q, want kubernetes.io/tls", secret)
	}
}

func webhookCertificateRBACIsScoped(t *testing.T, cluster *harness.K3sCluster) {
	t.Helper()

	const account = "g0efilter-controller"

	tests := []struct {
		name      string
		namespace string
		verb      string
		resource  string
		want      bool
	}{
		{
			name: "reads its serving certificate", namespace: "g0efilter-system",
			verb: "get", resource: "secret/g0efilter-webhook-cert", want: true,
		},
		{
			name: "cannot read another secret", namespace: "g0efilter-system",
			verb: "get", resource: "secret/unrelated", want: false,
		},
		{
			name: "cannot create secrets in workloads", namespace: webhookNamespace,
			verb: "create", resource: "secrets", want: false,
		},
		{
			name: "publishes its CA", verb: "update",
			resource: "mutatingwebhookconfiguration/g0efilter-sidecar-injector", want: true,
		},
		{
			name: "cannot update another webhook", verb: "update",
			resource: "mutatingwebhookconfiguration/unrelated", want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cluster.CanI(t, account, tt.namespace, tt.verb, tt.resource); got != tt.want {
				t.Errorf("CanI(%s %s) = %t, want %t", tt.verb, tt.resource, got, tt.want)
			}
		})
	}
}
