package e2e_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

const dnsStrictNamespace = "dns-strict"

// The API server's Service name: cluster DNS answers it with kubernetesAPI.
const kubernetesAPIName = "kubernetes.default.svc.cluster.local"

// dnsStrictWorkload injects a dns-strict sidecar that names no resolver and no
// upstream, so its proxy has to find cluster DNS in the pod's resolv.conf.
func dnsStrictWorkload(t *testing.T, cluster *harness.K3sCluster) string {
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
    image: %[2]s
    mode: dns-strict
  egress:
    - name: allowed-site
      to:
        - domainNames: ['probe.g0lab.com']
    - name: cluster-api
      to:
        - domainNames: ['%[3]s']
`, dnsStrictNamespace, harness.AgentImage, kubernetesAPIName))

	cluster.WaitForConfigMapContains(t, dnsStrictNamespace, "g0efilter-web", "policy.yaml", kubernetesAPIName)
	cluster.Kubectl(t, "wait", "--for=condition=Ready", "-n", dnsStrictNamespace,
		"egresspolicy/web", "--timeout=3m")

	cluster.ApplyManifest(t, fmt.Sprintf(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: %s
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
          image: docker.io/alpine/curl:latest
          command: ['sh', '-c', 'sleep infinity']
`, dnsStrictNamespace))

	pod := cluster.WaitForPodReady(t, dnsStrictNamespace, "app=web")
	cluster.WaitForPodLog(t, dnsStrictNamespace, pod, "g0efilter", "startup.ready")

	return pod
}

// The proxy forwards to the resolver kubelet wrote into resolv.conf, not Docker's
// 127.0.0.11, which does not exist in a pod.
func dnsStrictFindsClusterDNSItself(t *testing.T, cluster *harness.K3sCluster, pod string) {
	t.Helper()

	if upstreams := cluster.Get(t, dnsStrictNamespace, "pod", pod,
		"{.spec.initContainers[0].env[?(@.name=='DNS_UPSTREAMS')].value}"); upstreams != "" {
		t.Fatalf("the sidecar was given DNS_UPSTREAMS=%q; discovery is what this proves", upstreams)
	}

	for line := range strings.SplitSeq(cluster.PodLogs(t, dnsStrictNamespace, pod, "g0efilter"), "\n") {
		if strings.Contains(line, "dns.listen") {
			if !strings.Contains(line, clusterDNS+":53") {
				t.Errorf("the proxy did not choose cluster DNS (%s): %s", clusterDNS, line)
			}

			return
		}
	}

	t.Errorf("the sidecar never logged dns.listen:\n%s", cluster.PodLogs(t, dnsStrictNamespace, pod, "g0efilter"))
}

// httpCode is curl's status for url with no retry, "000" when nothing answered.
func httpCode(t *testing.T, cluster *harness.K3sCluster, pod, url string) string {
	t.Helper()

	out, _ := cluster.Exec(t, dnsStrictNamespace, pod, "app",
		"curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "--connect-timeout", "5", "--max-time", "10", url)

	// kubectl appends "command terminated with exit code N" when curl fails.
	code, _, _ := strings.Cut(strings.TrimSpace(out), "command terminated")

	return strings.TrimSpace(code)
}

// dns-strict opens an address only once an allowed name resolves to it, and before
// the answer reaches the client: its first connection, with no retry, gets through.
func dnsStrictOpensAServiceOnlyOnceItsNameResolves(t *testing.T, cluster *harness.K3sCluster, pod string) {
	t.Helper()

	if code := httpCode(t, cluster, pod, "https://"+kubernetesAPI+"/livez"); code != "000" {
		t.Fatalf("the API server's address answered (%s) before any allowed name resolved to it", code)
	}

	// The trailing dot skips the search list, so this is the name's own answer.
	if code := httpCode(t, cluster, pod, "https://"+kubernetesAPIName+"./livez"); code == "000" {
		t.Errorf("the first connection after an allowed answer was blocked:\n%s",
			cluster.PodLogs(t, dnsStrictNamespace, pod, "g0efilter"))
	}
}

// Pods resolve with ndots:5, so a short name first walks the namespace's search
// list; an allowed external name must still resolve to its real address.
func dnsStrictReachesAnAllowedExternalName(t *testing.T, cluster *harness.K3sCluster, pod string) {
	t.Helper()

	out, ok := cluster.CurlExternal(t, dnsStrictNamespace, pod, "app", "https://probe.g0lab.com")
	if !ok {
		t.Errorf("an allowed external name was not reachable: %s\n%s", out,
			cluster.PodLogs(t, dnsStrictNamespace, pod, "g0efilter"))
	}
}

// A name the policy does not allow gets the sinkhole address, and an address no
// allowed answer named stays closed, Services included.
func dnsStrictRefusesWhatThePolicyDoesNotAllow(t *testing.T, cluster *harness.K3sCluster, pod string) {
	t.Helper()

	out, _ := cluster.Exec(t, dnsStrictNamespace, pod, "app", "nslookup", "-type=A", "denied.g0lab.com.")
	if !strings.Contains(out, "0.0.0.0") {
		t.Errorf("a denied name was not sinkholed:\n%s", out)
	}

	cluster.WaitForPodLog(t, dnsStrictNamespace, pod, "g0efilter", "denied.g0lab.com")

	if code := httpCode(t, cluster, pod, "http://"+clusterDNS+":9153/metrics"); code != "000" {
		t.Errorf("an address no allowed answer named was reachable (%s)", code)
	}
}
