package e2e_test

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

const (
	refusedNamespace = "refused-policy"
	sidecarWait      = 3 * time.Minute
	peerNamespace    = "fail-closed-peer"
	peerWait         = time.Minute
)

// controlledPeer runs, for the workload named name, a pod answering HTTP on 80 and TCP
// on 8080, and an unfiltered pod beside it: the control path that shows the peer is up.
func controlledPeer(t *testing.T, cluster *harness.K3sCluster, name string) (string, string) {
	t.Helper()

	cluster.ApplyManifest(t, fmt.Sprintf(`
apiVersion: v1
kind: Namespace
metadata:
  name: %[1]s
---
apiVersion: v1
kind: Pod
metadata:
  name: peer-%[2]s
  namespace: %[1]s
  labels:
    app: peer-%[2]s
spec:
  containers:
    - name: peer
      image: %[3]s
      command:
        - sh
        - -c
        - |
          reply='HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'
          serve() { while true; do printf "$reply" | nc -l -p "$1"; done; }
          serve 80 & serve 8080
---
apiVersion: v1
kind: Pod
metadata:
  name: control-%[2]s
  namespace: %[1]s
  labels:
    app: control-%[2]s
spec:
  containers:
    - name: control
      image: %[3]s
      command: ['sh', '-c', 'sleep infinity']
`, peerNamespace, name, harness.TesterImage))

	t.Cleanup(func() {
		_, _ = cluster.TryKubectl("delete", "pod", "-n", peerNamespace, "peer-"+name, "control-"+name, "--wait=false")
	})

	cluster.WaitForPodReady(t, peerNamespace, "app=peer-"+name)

	return strings.TrimSpace(cluster.Get(t, peerNamespace, "pod", "peer-"+name, "{.status.podIP}")),
		cluster.WaitForPodReady(t, peerNamespace, "app=control-"+name)
}

// The rules live in the pod's network namespace, not the agent, so egress stays closed
// while no agent serves: its process frozen, unable to proxy or change them.
func noServingAgentKeepsTheWorkloadFiltered(t *testing.T, cluster *harness.K3sCluster, namespace, pod string) {
	t.Helper()

	peer, control := controlledPeer(t, cluster, namespace)

	// No policy names the peer: one probe is a port the proxies own, one a port they do not.
	probes := [][]string{
		{"curl", "-fsS", "-o", "/dev/null", "--max-time", "5", "http://" + peer + "/"},
		{"nc", "-z", "-w", "3", peer, "8080"},
	}

	reachable := func(t *testing.T, probe []string) {
		t.Helper()

		harness.Eventually(t, peerWait, time.Second, func() (bool, string) {
			out, ok := cluster.Exec(t, peerNamespace, control, "control", probe...)

			return ok, fmt.Sprintf("the unfiltered control pod could not run %v against the peer: %s", probe, out)
		})
	}

	for _, probe := range probes {
		reachable(t, probe)
	}

	cluster.FreezeSidecar(t, namespace, pod, "g0efilter", func(t *testing.T) {
		t.Helper()

		// The peer answers the control path either side of each attempt, so a refusal is
		// the filter's, not the peer's.
		for _, probe := range probes {
			reachable(t, probe)

			if out, ok := cluster.Exec(t, namespace, pod, "app", probe...); ok {
				t.Errorf("%v reached the peer with no agent serving: %s", probe, out)
			}

			reachable(t, probe)
		}
	})

	if out, ok := cluster.CurlExternal(t, namespace, pod, "app", "https://probe.g0lab.com"); !ok {
		t.Errorf("the resumed sidecar did not let an allowed host through: %s", out)
	}
}

// A sidecar exits on a policy it refuses rather than run unfiltered, so its startup
// probe never passes and the app never starts; a valid policy is the control.
func refusedPolicyNeverStartsTheApp(t *testing.T, cluster *harness.K3sCluster) {
	t.Helper()

	cluster.ApplyManifest(t, fmt.Sprintf(`
apiVersion: v1
kind: Namespace
metadata:
  name: %[1]s
  labels:
    pod-security.kubernetes.io/enforce: privileged
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: valid
  namespace: %[1]s
data:
  policy.yaml: |
    allowlist:
      domains:
        - 'probe.g0lab.com'
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: refused
  namespace: %[1]s
data:
  policy.yaml: |
    allowlist:
      domains:
        - 'probe.g0lab.com'
        - 'exa mple.com'
`, refusedNamespace))

	t.Cleanup(func() { _, _ = cluster.TryKubectl("delete", "namespace", refusedNamespace, "--wait=false") })

	for _, policy := range []string{"valid", "refused"} {
		cluster.ApplyManifest(t, refusedPolicyPod(policy))
	}

	cluster.WaitForPodReady(t, refusedNamespace, "app=valid")

	harness.Eventually(t, sidecarWait, time.Second, func() (bool, string) {
		restarts, _ := strconv.Atoi(strings.TrimSpace(cluster.Get(t, refusedNamespace, "pod", "refused",
			"{.status.initContainerStatuses[?(@.name=='g0efilter')].restartCount}")))

		return restarts > 0, "the sidecar given a refused policy has not exited yet"
	})

	// A crashed container's log may be the current or the previous instance's.
	harness.Eventually(t, sidecarWait, time.Second, func() (bool, string) {
		current, _ := cluster.TryKubectl("logs", "-n", refusedNamespace, "refused", "-c", "g0efilter")
		previous, _ := cluster.TryKubectl("logs", "-n", refusedNamespace, "refused", "-c", "g0efilter", "--previous")

		return strings.Contains(current+previous, "policy.read_error"),
			"the sidecar has not reported the refused policy:\n" + current + previous
	})

	if started := cluster.Get(t, refusedNamespace, "pod", "refused",
		"{.status.containerStatuses[?(@.name=='app')].started}"); strings.TrimSpace(started) == "true" {
		t.Error("the app started although its sidecar refused the policy")
	}
}

// refusedPolicyPod mounts the named ConfigMap into a sidecar carrying the startup
// probe the packaging injects.
func refusedPolicyPod(policy string) string {
	return fmt.Sprintf(`
apiVersion: v1
kind: Pod
metadata:
  name: %[2]s
  namespace: %[1]s
  labels:
    app: %[2]s
spec:
  initContainers:
    - name: g0efilter
      image: %[3]s
      imagePullPolicy: IfNotPresent
      restartPolicy: Always
      startupProbe:
        exec:
          command: ['/app/g0efilter', 'healthcheck']
        periodSeconds: 1
        timeoutSeconds: 1
        failureThreshold: 150
      env:
        - name: FILTER_MODE
          value: https
        - name: POLICY_PATH
          value: /app/policy/policy.yaml
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        readOnlyRootFilesystem: true
        capabilities:
          drop: ['ALL']
          add: ['NET_ADMIN']
      volumeMounts:
        - name: policy
          mountPath: /app/policy
          readOnly: true
  containers:
    - name: app
      image: %[4]s
      command: ['sh', '-c', 'sleep infinity']
  volumes:
    - name: policy
      configMap:
        name: %[2]s
`, refusedNamespace, policy, harness.AgentImage, harness.TesterImage)
}
