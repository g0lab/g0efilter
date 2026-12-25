//nolint:testpackage // Need access to internal implementation details
package controller

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/controller/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// startEnvtest runs a real kube-apiserver and etcd with the generated CRDs installed.
//
//nolint:ireturn // controller-runtime exposes only the client.Client interface
func startEnvtest(t *testing.T) client.Client {
	t.Helper()

	_, c := startEnvironment(t)

	return c
}

//nolint:gochecknoglobals // one control plane for every schema test, stopped by TestMain
var schemaCluster struct {
	start       sync.Once
	environment *envtest.Environment
	client      client.Client
}

func TestMain(m *testing.M) {
	code := m.Run()

	if schemaCluster.environment != nil {
		_ = schemaCluster.environment.Stop()
	}

	os.Exit(code)
}

// schemaClient stores nothing, so the tests of the CRDs' own validation can share it.
//
//nolint:ireturn // controller-runtime exposes only the client.Client interface
func schemaClient(t *testing.T) client.Client {
	t.Helper()

	schemaCluster.start.Do(func() {
		schemaCluster.environment, schemaCluster.client = launchEnvironment(t)
		createNamespace(t, schemaCluster.client, nil)
	})

	if schemaCluster.client == nil {
		t.Skip("the shared control plane did not start; see the first test that needed it")
	}

	return client.NewDryRunClient(schemaCluster.client)
}

//nolint:ireturn // controller-runtime exposes only the client.Client interface
func startEnvironment(t *testing.T) (*envtest.Environment, client.Client) {
	t.Helper()

	environment, c := launchEnvironment(t)

	t.Cleanup(func() { _ = environment.Stop() })

	return environment, c
}

//nolint:ireturn // controller-runtime exposes only the client.Client interface
func launchEnvironment(t *testing.T) (*envtest.Environment, client.Client) {
	t.Helper()

	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("KUBEBUILDER_ASSETS is required in CI; run `go tool setup-envtest use -p path`")
		}

		t.Skip("KUBEBUILDER_ASSETS is not set; run scripts/test-go.sh or setup-envtest")
	}

	environment := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "..", "deploy", "crds")},
		ErrorIfCRDPathMissing: true,
	}

	// Named so the API server starts on a machine with no default route.
	environment.ControlPlane.GetAPIServer().Configure().
		Set("advertise-address", "192.0.2.1").
		Append("enable-admission-plugins", "OwnerReferencesPermissionEnforcement")

	cfg, err := environment.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}

	return environment, newEnvtestClient(t, cfg)
}

//nolint:ireturn // controller-runtime exposes only the client.Client interface
func newEnvtestClient(t *testing.T, cfg *rest.Config) client.Client {
	t.Helper()

	scheme := testScheme(t)

	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("build client: %v", err)
	}

	return c
}

func createNamespace(t *testing.T, c client.Client, labels map[string]string) {
	t.Helper()

	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNS, Labels: labels}}

	err := c.Create(context.Background(), ns)
	if err != nil {
		t.Fatalf("create namespace: %v", err)
	}
}

// The API server is what rejects a bad policy before the controller ever sees it, so
// the generated CRD has to carry the validation the Go types declare.
//
//nolint:paralleltest // starts a real apiserver and etcd
func TestCRDRejectsInvalidPolicies(t *testing.T) {
	c := schemaClient(t)

	tests := []struct {
		name    string
		mutate  func(*v1alpha1.EgressPolicy)
		wantErr string
	}{
		{
			name: "port above the maximum",
			mutate: func(p *v1alpha1.EgressPolicy) {
				p.Spec.Egress[0].Ports = []v1alpha1.EgressPort{{Protocol: "TCP", Port: 70000}}
			},
			wantErr: "should be less than or equal to 65535",
		},
		{
			name: "port below the minimum",
			mutate: func(p *v1alpha1.EgressPolicy) {
				p.Spec.Egress[0].Ports = []v1alpha1.EgressPort{{Protocol: "TCP", Port: 0}}
			},
			wantErr: "should be greater than or equal to 1",
		},
		{
			name: "protocol outside the enum",
			mutate: func(p *v1alpha1.EgressPolicy) {
				p.Spec.Egress[0].Ports = []v1alpha1.EgressPort{{Protocol: "SCTP", Port: 443}}
			},
			wantErr: "Unsupported value",
		},
		{
			name:    "rule with no destination",
			mutate:  func(p *v1alpha1.EgressPolicy) { p.Spec.Egress[0].To = nil },
			wantErr: "to",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) { //nolint:paralleltest // shares one apiserver
			policy := egressPolicy("invalid", rule("r", []string{"api.example.com"}, nil))
			policy.Name = "invalid-" + strings.ReplaceAll(tc.name, " ", "-")

			tc.mutate(policy)

			err := c.Create(context.Background(), policy)
			if err == nil {
				t.Fatal("the API server accepted an invalid policy")
			}

			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error does not mention %q: %v", tc.wantErr, err)
			}
		})
	}
}

//nolint:paralleltest // starts a real apiserver and etcd
func TestCRDAcceptsAValidPolicy(t *testing.T) {
	c := schemaClient(t)

	policy := egressPolicy("valid", rule("apis", []string{"api.example.com", "*.cdn.example.com"}, nil))
	policy.Spec.Egress[0].Ports = []v1alpha1.EgressPort{
		{Protocol: "TCP", Port: 443},
		{Protocol: "UDP", Port: 53},
	}

	err := c.Create(context.Background(), policy)
	if err != nil {
		t.Fatalf("the API server rejected a valid policy: %v", err)
	}
}

// The protocol default is declared on the type; only a real API server applies it.
//
//nolint:paralleltest // starts a real apiserver and etcd
func TestCRDDefaultsProtocolToTCP(t *testing.T) {
	c := schemaClient(t)

	policy := egressPolicy("defaulted", rule("apis", []string{"api.example.com"}, nil))
	policy.Spec.Egress[0].Ports = []v1alpha1.EgressPort{{Protocol: "", Port: 443}}

	err := c.Create(context.Background(), policy)
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}

	if got := policy.Spec.Egress[0].Ports[0].Protocol; got != "TCP" {
		t.Errorf("protocol = %q, want the TCP default", got)
	}
}

// Reconciling against a real API server exercises the status subresource and the
// ConfigMap write path, neither of which the fake client models faithfully.
//
//nolint:paralleltest // starts a real apiserver and etcd
func TestReconcileAgainstARealAPIServer(t *testing.T) {
	c := startEnvtest(t)

	createNamespace(t, c, map[string]string{"tier": "prod"})

	policy := egressPolicy("web", rule("apis", []string{"api.example.com"}, nil))

	err := c.Create(context.Background(), policy)
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}

	cluster := clusterPolicy("dns", map[string]string{"tier": "prod"}, rule("dns", nil, []string{"10.96.0.10"}))

	err = c.Create(context.Background(), cluster)
	if err != nil {
		t.Fatalf("create cluster policy: %v", err)
	}

	reconciler := &EgressPolicyReconciler{Client: c, Scheme: testScheme(t)}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	_, err = reconciler.Reconcile(ctx, ctrl.Request{
		NamespacedName: client.ObjectKey{Namespace: testNS, Name: "web"},
	})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	assertRenderedConfigMap(ctx, t, c)
	assertReadyStatus(ctx, t, c)
}

func assertRenderedConfigMap(ctx context.Context, t *testing.T, c client.Client) {
	t.Helper()

	var configMap corev1.ConfigMap

	err := c.Get(ctx, client.ObjectKey{Namespace: testNS, Name: "g0efilter-web"}, &configMap)
	if err != nil {
		t.Fatalf("get rendered ConfigMap: %v", err)
	}

	document := configMap.Data[PolicyKey]

	for _, want := range []string{"api.example.com", "10.96.0.10"} {
		if !strings.Contains(document, want) {
			t.Errorf("rendered policy missing %q:\n%s", want, document)
		}
	}

	if len(configMap.OwnerReferences) != 1 || configMap.OwnerReferences[0].Name != "web" {
		t.Errorf("owner references = %v", configMap.OwnerReferences)
	}
}

func assertReadyStatus(ctx context.Context, t *testing.T, c client.Client) {
	t.Helper()

	var stored v1alpha1.EgressPolicy

	err := c.Get(ctx, client.ObjectKey{Namespace: testNS, Name: "web"}, &stored)
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}

	if stored.Status.ConfigMapName != "g0efilter-web" {
		t.Errorf("status.configMapName = %q", stored.Status.ConfigMapName)
	}

	assertReadyCondition(t, &stored, metav1.ConditionTrue, reasonRendered)
}

// Short names are how operators reach the API; a clash would only show up here.
//
//nolint:paralleltest // starts a real apiserver and etcd
func TestCRDIsReachableByShortName(t *testing.T) {
	c := schemaClient(t)

	for name, want := range map[string]string{"egresspolicies": "g0ep", "clusteregresspolicies": "g0cep"} {
		crd := &unstructured.Unstructured{}
		crd.SetAPIVersion("apiextensions.k8s.io/v1")
		crd.SetKind("CustomResourceDefinition")

		err := c.Get(context.Background(), client.ObjectKey{Name: name + "." + v1alpha1.GroupVersion.Group}, crd)
		if err != nil {
			t.Fatalf("get the CRD: %v", err)
		}

		accepted, _, err := unstructured.NestedStringSlice(crd.Object, "status", "acceptedNames", "shortNames")
		if err != nil || !slices.Contains(accepted, want) {
			t.Errorf("%s is served under the short names %v (%v), want %s", name, accepted, err, want)
		}
	}
}

// The validator reads the other policies as committed, so a namespaced and a cluster
// edit admitted at the same instant can still commit a combination no sidecar can
// enforce. The reconciler is what has to hold the line then.
//
//nolint:paralleltest // starts a real apiserver and etcd
func TestARacedClusterBaselineIsCaughtByTheReconciler(t *testing.T) {
	c := startEnvtest(t)

	createNamespace(t, c, map[string]string{"tier": "prod"})

	policy := egressPolicy("web", rule("apis", []string{"api.example.com"}, nil))
	policy.Spec.Sidecar.Mode = "https"

	err := c.Create(context.Background(), policy)
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}

	reconciler := &EgressPolicyReconciler{Client: c, Scheme: testScheme(t)}

	reconcile(t, reconciler, "web")

	before := getConfigMap(t, c, "g0efilter-web").Data[PolicyKey]

	// A baseline validated against the policy as it was: its domain port is enforceable
	// only in dns-strict, and the policy this merges into runs https.
	baseline := clusterPolicy("baseline", map[string]string{"tier": "prod"}, v1alpha1.EgressRule{
		Name:  "domain-port",
		To:    []v1alpha1.EgressPeer{{DomainNames: []string{"api.example.com"}}},
		Ports: []v1alpha1.EgressPort{{Protocol: "TCP", Port: 8443}},
	})

	err = c.Create(context.Background(), baseline)
	if err != nil {
		t.Fatalf("create cluster policy: %v", err)
	}

	reconcile(t, reconciler, "web")

	if got := getConfigMap(t, c, "g0efilter-web").Data[PolicyKey]; got != before {
		t.Errorf("an unenforceable combination rewrote the ConfigMap:\n%s", got)
	}

	stored := getPolicy(t, c, "web")
	assertReadyCondition(t, stored, metav1.ConditionFalse, reasonInvalidPolicy)
}
