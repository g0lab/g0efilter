//nolint:testpackage // Need access to internal implementation details
package controller

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/yaml"
)

// shippedConfig acts with the ClusterRole deploy/controller grants and nothing else.
func shippedConfig(t *testing.T, environment *envtest.Environment, admin client.Client) *rest.Config {
	t.Helper()

	const user = "g0efilter-controller"

	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "controller", "role.yaml"))
	if err != nil {
		t.Fatalf("read the shipped role: %v", err)
	}

	var role rbacv1.ClusterRole

	err = yaml.UnmarshalStrict(raw, &role)
	if err != nil {
		t.Fatalf("parse the shipped role: %v", err)
	}

	binding := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: role.Name},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
		Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}},
	}

	for _, object := range []client.Object{&role, binding} {
		err = admin.Create(context.Background(), object)
		if err != nil {
			t.Fatalf("create %T: %v", object, err)
		}
	}

	authenticated, err := environment.AddUser(envtest.User{Name: user}, nil)
	if err != nil {
		t.Fatalf("add the controller's user: %v", err)
	}

	return authenticated.Config()
}

// OpenShift enforces owner references: a blocking one needs access to the owner's finalizers.
//
//nolint:paralleltest // starts a real apiserver and etcd
func TestTheShippedRoleRendersAPolicyWhereOwnerReferencesAreEnforced(t *testing.T) {
	environment, admin := startEnvironment(t)

	createNamespace(t, admin, nil)

	err := admin.Create(context.Background(), egressPolicy("web", rule("apis", []string{"api.example.com"}, nil)))
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}

	reconciler := &EgressPolicyReconciler{
		Client: newEnvtestClient(t, shippedConfig(t, environment, admin)), Scheme: testScheme(t),
	}

	reconcile(t, reconciler, "web")

	assertReadyCondition(t, getPolicy(t, admin, "web"), metav1.ConditionTrue, reasonRendered)
}

// The API server holds label values to 63 characters but object names to 253.
//
//nolint:paralleltest // starts a real apiserver and etcd
func TestAPolicyWithALongNameIsRendered(t *testing.T) {
	c := startEnvtest(t)

	createNamespace(t, c, nil)

	reconciler := &EgressPolicyReconciler{Client: c, Scheme: testScheme(t)}

	for name, policyName := range map[string]string{
		"longer than a label value":         strings.Repeat("a", 64),
		"longer than its ConfigMap's name":  strings.Repeat("b", 250),
		"cut for its ConfigMap after a dot": strings.Repeat("c", 229) + "." + strings.Repeat("d", 20),
	} {
		t.Run(name, func(t *testing.T) { //nolint:paralleltest // shares one apiserver
			err := c.Create(context.Background(), egressPolicy(policyName, rule("apis", []string{"api.example.com"}, nil)))
			if err != nil {
				t.Fatalf("create policy: %v", err)
			}

			reconcile(t, reconciler, policyName)

			assertReadyCondition(t, getPolicy(t, c, policyName), metav1.ConditionTrue, reasonRendered)
		})
	}
}

// The CRD schema takes any operator, so the reconciler has to report the ones it cannot read.
//
//nolint:paralleltest // starts a real apiserver and etcd
func TestAnUnreadableSelectorMarksThePolicyUnready(t *testing.T) {
	c := startEnvtest(t)

	createNamespace(t, c, nil)

	unreadable := []metav1.LabelSelectorRequirement{{Key: "app", Operator: "Equals", Values: []string{"web"}}}
	reconciler := &EgressPolicyReconciler{Client: c, Scheme: testScheme(t)}

	own := egressPolicy("own", rule("apis", []string{"api.example.com"}, nil))
	own.Spec.PodSelector.MatchExpressions = unreadable

	err := c.Create(context.Background(), own)
	if err != nil {
		t.Fatalf("the API server refused the policy: %v", err)
	}

	reconcile(t, reconciler, "own")
	assertReadyCondition(t, getPolicy(t, c, "own"), metav1.ConditionFalse, reasonInvalidPolicy)

	baseline := clusterPolicy("baseline", nil, rule("dns", nil, []string{"10.96.0.10"}))
	baseline.Spec.NamespaceSelector.MatchExpressions = unreadable

	for _, object := range []client.Object{egressPolicy("web", rule("apis", []string{"api.example.com"}, nil)), baseline} {
		err = c.Create(context.Background(), object)
		if err != nil {
			t.Fatalf("the API server refused %T: %v", object, err)
		}
	}

	reconcile(t, reconciler, "web")
	assertReadyCondition(t, getPolicy(t, c, "web"), metav1.ConditionFalse, reasonInvalidPolicy)
}

// startShippedManager runs the controller as deployed: its role, cache and watches.
func startShippedManager(t *testing.T, restConfig *rest.Config) {
	t.Helper()

	ctrl.SetLogger(zap.New(zap.WriteTo(io.Discard)))

	mgr, err := ctrl.NewManager(restConfig, ctrl.Options{
		Scheme: testScheme(t), Cache: CacheOptions(), Metrics: metricsserver.Options{BindAddress: "0"},
		Controller: config.Controller{SkipNameValidation: new(true)}, // go test -count runs it again
	})
	if err != nil {
		t.Fatalf("create the manager: %v", err)
	}

	err = (&EgressPolicyReconciler{Client: mgr.GetClient(), Scheme: mgr.GetScheme()}).SetupWithManager(mgr)
	if err != nil {
		t.Fatalf("set up the controller: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)

	go func() { stopped <- mgr.Start(ctx) }()

	t.Cleanup(func() {
		cancel()

		err := <-stopped
		if err != nil {
			t.Errorf("the manager failed: %v", err)
		}
	})
}

// eventually waits for the controller to act on a watched change.
func eventually(t *testing.T, what string, met func() bool) {
	t.Helper()

	deadline := time.Now().Add(20 * time.Second)
	for !met() {
		if time.Now().After(deadline) {
			t.Fatalf("the controller never noticed: %s", what)
		}

		time.Sleep(50 * time.Millisecond)
	}
}

// Nothing polls, so each input the status and the ConfigMap depend on must be watched.
//
//nolint:paralleltest // starts a real apiserver and etcd
func TestTheDeployedControllerFollowsEveryChangeItDependsOn(t *testing.T) {
	environment, admin := startEnvironment(t)
	ctx := t.Context()
	key := client.ObjectKey{Namespace: testNS, Name: ConfigMapNameFor("web")}

	createNamespace(t, admin, nil)
	startShippedManager(t, shippedConfig(t, environment, admin))

	do := func(err error) {
		t.Helper()

		if err != nil {
			t.Fatalf("change the cluster: %v", err)
		}
	}
	document := func() string {
		var configMap corev1.ConfigMap

		_ = admin.Get(ctx, key, &configMap)

		return configMap.Data[PolicyKey]
	}

	do(admin.Create(ctx, egressPolicy("web", rule("apis", []string{"api.example.com"}, nil))))
	eventually(t, "a new policy", func() bool { return strings.Contains(document(), "api.example.com") })

	prod := map[string]string{"tier": "prod"}
	do(admin.Create(ctx, clusterPolicy("dns", prod, rule("dns", nil, []string{"10.96.0.10"}))))
	do(admin.Update(ctx, namespace(prod)))
	eventually(t, "a namespace label", func() bool { return strings.Contains(document(), "10.96.0.10") })

	do(admin.Delete(ctx, clusterPolicy("dns", nil)))
	eventually(t, "a deleted baseline", func() bool { return !strings.Contains(document(), "10.96.0.10") })

	emptied := &corev1.ConfigMap{}
	do(admin.Get(ctx, key, emptied))
	emptied.Labels, emptied.Data = nil, nil
	do(admin.Update(ctx, emptied))
	eventually(t, "a ConfigMap stripped of its data and labels",
		func() bool { return strings.Contains(document(), "api.example.com") })

	do(admin.Delete(ctx, emptied))
	eventually(t, "a deleted ConfigMap", func() bool { return strings.Contains(document(), "api.example.com") })

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: testNS},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:1"}}},
	}
	do(admin.Create(ctx, pod))

	pod.Status.Phase = corev1.PodRunning
	do(admin.Status().Update(ctx, pod))
	eventually(t, "a pod that started", func() bool { return getPolicy(t, admin, "web").Status.OutOfDatePods == 1 })
}
