package webhook_test

import (
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/controller/api/v1alpha1"
	g0webhook "github.com/g0lab/g0efilter/controller/internal/webhook"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

const (
	mandatoryNS = "mandatory"
	optionalNS  = "optional"
	unlabeledNS = "mandatory-uninjected"
)

// startPolicyEnvtest applies deploy/mandatory to a real kube-apiserver, which runs the CEL.
//
//nolint:ireturn // controller-runtime exposes only the client.Client interface
func startPolicyEnvtest(t *testing.T, digests ...string) client.Client {
	t.Helper()

	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("KUBEBUILDER_ASSETS is required in CI; run `go tool setup-envtest use -p path`")
		}

		t.Skip("KUBEBUILDER_ASSETS is not set; run scripts/test-go.sh or setup-envtest")
	}

	environment := &envtest.Environment{}
	// Named so the API server starts on a machine with no default route.
	environment.ControlPlane.GetAPIServer().Configure().Set("advertise-address", "192.0.2.1")

	cfg, err := environment.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}

	t.Cleanup(func() { _ = environment.Stop() })

	c, err := client.New(cfg, client.Options{Scheme: testScheme(t)})
	if err != nil {
		t.Fatalf("build client: %v", err)
	}

	for name, labels := range map[string]map[string]string{
		mandatoryNS: {"g0efilter.g0lab.com/inject": "enabled", g0webhook.MandatoryLabel: "true"},
		optionalNS:  {"g0efilter.g0lab.com/inject": "enabled"},
		unlabeledNS: {g0webhook.MandatoryLabel: "true"},
	} {
		err = c.Create(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}})
		if err != nil {
			t.Fatalf("create namespace %s: %v", name, err)
		}
	}

	for _, object := range mandatoryObjects(t, digests) {
		err = c.Create(context.Background(), object)
		if err != nil {
			t.Fatalf("apply %s %s: %v", object.GetKind(), object.GetName(), err)
		}
	}

	waitForThePolicy(t, c)

	return c
}

func mandatoryObjects(t *testing.T, digests []string) []*unstructured.Unstructured {
	t.Helper()

	path := filepath.Join("..", "..", "..", "deploy", "mandatory", "admission-policy.yaml")

	file, err := os.Open(path) //nolint:gosec // a fixed repository path
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}

	defer func() { _ = file.Close() }()

	decoder := utilyaml.NewYAMLOrJSONDecoder(file, 4096)

	var objects []*unstructured.Unstructured

	for {
		object := &unstructured.Unstructured{}

		err = decoder.Decode(&object.Object)
		if errors.Is(err, io.EOF) {
			return objects
		}

		if err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}

		if len(digests) > 0 && object.GetKind() == "ValidatingAdmissionPolicy" {
			allowDigests(t, object, digests)
		}

		if len(object.Object) > 0 {
			objects = append(objects, object)
		}
	}
}

// allowDigests lists digests in the policy, as the chart's mandatory.allowedDigests does.
func allowDigests(t *testing.T, policy *unstructured.Unstructured, digests []string) {
	t.Helper()

	variables, _, err := unstructured.NestedSlice(policy.Object, "spec", "variables")
	if err != nil {
		t.Fatal(err)
	}

	for _, entry := range variables {
		if variable, _ := entry.(map[string]any); variable["name"] == "allowedDigests" {
			variable["expression"] = "['" + strings.Join(digests, "', '") + "']"
		}
	}

	err = unstructured.SetNestedSlice(policy.Object, variables, "spec", "variables")
	if err != nil {
		t.Fatal(err)
	}
}

// waitForThePolicy returns once the API server, which loads a policy
// asynchronously, refuses a pod with no sidecar.
func waitForThePolicy(t *testing.T, c client.Client) {
	t.Helper()

	deadline := time.Now().Add(time.Minute)

	for {
		err := tryCreate(c, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "probe", Namespace: mandatoryNS},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:1"}}},
		})
		if err != nil && strings.Contains(err.Error(), "g0efilter:") {
			return
		}

		if time.Now().After(deadline) {
			t.Fatalf("the mandatory policy never took effect; last result: %v", err)
		}

		time.Sleep(200 * time.Millisecond)
	}
}

func tryCreate(c client.Client, subject *corev1.Pod) error {
	return c.Create(context.Background(), subject.DeepCopy(), client.DryRunAll) //nolint:wrapcheck // compared as text
}

func refusedByThePolicy(err error) bool {
	return err != nil && strings.Contains(err.Error(), "g0efilter:")
}

// injectedPod is what the webhook makes of a plain pod in a mandatory namespace.
func injectedPod(t *testing.T) *corev1.Pod {
	t.Helper()

	injector := newInjectorIn(t, map[string]string{g0webhook.MandatoryLabel: "true"},
		policy("web", map[string]string{"app": "web"}, v1alpha1.SidecarSpec{}))

	response, patched := admit(t, injector, pod(map[string]string{"app": "web"}, nil))
	if patched == nil {
		t.Fatalf("the webhook did not inject the pod: %v", response.Result)
	}

	patched.Namespace = mandatoryNS
	patched.ResourceVersion = ""
	// The webhook's default moves with each release, and may predate a floor raised for the next.
	sidecarOf(patched).Image = floorSidecar

	return patched
}

const (
	// floorSidecar is the first release whose agent enforces ENFORCE_FLOOR, the
	// policy's minimumVersion, so it is the oldest a mandatory namespace admits.
	floorSidecar    = "docker.io/g0lab/g0efilter:v0.11.3"
	preFloorSidecar = "docker.io/g0lab/g0efilter:v0.11.2"
)

func app(subject *corev1.Pod) *corev1.Container {
	return &subject.Spec.Containers[0]
}

func sidecarOf(subject *corev1.Pod) *corev1.Container {
	return &subject.Spec.InitContainers[0]
}

func appAdds(capability corev1.Capability) func(*corev1.Pod) {
	return func(p *corev1.Pod) { app(p).SecurityContext.Capabilities.Add = []corev1.Capability{capability} }
}

func sidecarImage(image string) func(*corev1.Pod) {
	return func(p *corev1.Pod) { sidecarOf(p).Image = image }
}

func admittedInAMandatoryNamespace() map[string]func(*corev1.Pod) {
	return map[string]func(*corev1.Pod){
		"what the webhook injects":  func(*corev1.Pod) {},
		"a container dropping ALL":  func(p *corev1.Pod) { app(p).SecurityContext = dropping("ALL") },
		"a container dropping all":  func(p *corev1.Pod) { app(p).SecurityContext = dropping("all") },
		"a baseline capability add": appAdds("CHOWN"),
		"the sidecar by release and digest": sidecarImage("ghcr.io/g0lab/g0efilter:v0.12.0@sha256:" +
			strings.Repeat("a", 64)),
		"a shared process namespace": func(p *corev1.Pod) { p.Spec.ShareProcessNamespace = new(true) },
	}
}

func refusedSidecars() map[string]func(*corev1.Pod) {
	return map[string]func(*corev1.Pod){
		"a pod without the sidecar": func(p *corev1.Pod) { p.Spec.InitContainers, p.Spec.Volumes = nil, nil },
		"an init container before the sidecar": func(p *corev1.Pod) {
			early := corev1.Container{Name: "early", Image: "early:1", SecurityContext: dropping("ALL")}
			p.Spec.InitContainers = append([]corev1.Container{early}, p.Spec.InitContainers...)
		},
		"a sidecar from another registry":        sidecarImage("quay.io/g0lab/g0efilter:v0.12.0"),
		"a sidecar from a look-alike repository": sidecarImage("docker.io/g0lab/g0efilter-fork:v0.12.0"),
		// Each of these runs an agent the policy cannot show enforces ENFORCE_FLOOR.
		"a sidecar from before the floor": sidecarImage(preFloorSidecar),
		"a sidecar by digest alone":       sidecarImage("ghcr.io/g0lab/g0efilter@sha256:" + strings.Repeat("a", 64)),
		"a sidecar by a moving tag":       sidecarImage("docker.io/g0lab/g0efilter:latest"),
		"a sidecar by a pre-release tag":  sidecarImage("docker.io/g0lab/g0efilter:v0.12.0-rc.1"),
		"a sidecar by a patch below the floor": sidecarImage(preFloorSidecar + "@sha256:" +
			strings.Repeat("a", 64)),
		"a sidecar in audit mode": func(p *corev1.Pod) {
			for idx := range sidecarOf(p).Env {
				if sidecarOf(p).Env[idx].Name == "ENFORCE" {
					sidecarOf(p).Env[idx].Value = "audit"
				}
			}
		},
		"a sidecar with a second ENFORCE": func(p *corev1.Pod) {
			sidecarOf(p).Env = append(sidecarOf(p).Env, corev1.EnvVar{Name: "ENFORCE", Value: "audit"})
		},
		"a sidecar without the enforcement floor": func(p *corev1.Pod) {
			sidecarOf(p).Env = slices.DeleteFunc(sidecarOf(p).Env, func(e corev1.EnvVar) bool {
				return e.Name == g0webhook.FloorEnv
			})
		},
		"a sidecar with an audit floor": func(p *corev1.Pod) {
			for idx := range sidecarOf(p).Env {
				if sidecarOf(p).Env[idx].Name == g0webhook.FloorEnv {
					sidecarOf(p).Env[idx].Value = "audit"
				}
			}
		},
		"a sidecar with a second, empty floor": func(p *corev1.Pod) {
			sidecarOf(p).Env = append(sidecarOf(p).Env, corev1.EnvVar{Name: g0webhook.FloorEnv, Value: ""})
		},
		"a sidecar without NET_ADMIN": func(p *corev1.Pod) { sidecarOf(p).SecurityContext.Capabilities.Add = nil },
		"a sidecar keeping the default capabilities": func(p *corev1.Pod) {
			sidecarOf(p).SecurityContext.Capabilities.Drop = nil
		},
		"a sidecar without a startup probe":     func(p *corev1.Pod) { sidecarOf(p).StartupProbe = nil },
		"a sidecar without its policy mounted":  func(p *corev1.Pod) { sidecarOf(p).VolumeMounts = nil },
		"a sidecar with its policy elsewhere":   func(p *corev1.Pod) { sidecarOf(p).VolumeMounts[0].MountPath = "/tmp" },
		"a sidecar mounting one file as policy": func(p *corev1.Pod) { sidecarOf(p).VolumeMounts[0].SubPath = "x" },
		"a sidecar with its own policy volume":  func(p *corev1.Pod) { p.Spec.Volumes[0].ConfigMap.Name = "my-policy" },
	}
}

func refusedPods() map[string]func(*corev1.Pod) {
	return map[string]func(*corev1.Pod){
		"a container keeping NET_RAW": func(p *corev1.Pod) {
			app(p).SecurityContext.Capabilities.Drop = []corev1.Capability{"NET_ADMIN"}
		},
		// containerd prefixes CAP_ itself, so these drops may remove nothing.
		"a container dropping only CAP_ALL": func(p *corev1.Pod) { app(p).SecurityContext = dropping("CAP_ALL") },
		"a container dropping CAP_NET_RAW": func(p *corev1.Pod) {
			app(p).SecurityContext = dropping("CAP_NET_ADMIN", "CAP_NET_RAW")
		},
		"a container adding NET_RAW":    appAdds("net_raw"),
		"a container adding SYS_PTRACE": appAdds("SYS_PTRACE"),
		"a container adding ALL":        appAdds("ALL"),
		"a privileged container":        func(p *corev1.Pod) { app(p).SecurityContext.Privileged = new(true) },
		"the opt-out annotation":        func(p *corev1.Pod) { p.Annotations[g0webhook.InjectAnnotation] = "false" },
		"the opt-out label":             func(p *corev1.Pod) { p.Labels[g0webhook.InjectAnnotation] = "false" },
		"the host network":              func(p *corev1.Pod) { p.Spec.HostNetwork = true },
		"the host PID":                  func(p *corev1.Pod) { p.Spec.HostPID = true },
		"a hostPath volume": func(p *corev1.Pod) {
			p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: "host", VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{Path: "/"},
			}})
		},
		"a namespace the webhook does not watch": func(p *corev1.Pod) { p.Namespace = unlabeledNS },
	}
}

// The policy checks the final pod however it was assembled, and admits what the webhook injects.
//
//nolint:paralleltest // starts a real apiserver and etcd
func TestTheMandatoryPolicyAdmitsOnlyFilteredPodsThatCannotBypassTheFilter(t *testing.T) {
	c := startPolicyEnvtest(t)

	for name, mutate := range admittedInAMandatoryNamespace() {
		t.Run("admits "+name, func(t *testing.T) { //nolint:paralleltest // shares one apiserver
			subject := injectedPod(t)
			mutate(subject)

			err := tryCreate(c, subject)
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
		})
	}

	refused := refusedPods()
	maps.Copy(refused, refusedSidecars())

	for name, mutate := range refused {
		t.Run("refuses "+name, func(t *testing.T) { //nolint:paralleltest // shares one apiserver
			subject := injectedPod(t)
			mutate(subject)

			err := tryCreate(c, subject)
			if !refusedByThePolicy(err) {
				t.Fatalf("not refused by the policy: %v", err)
			}
		})
	}

	t.Run("leaves other namespaces alone", func(t *testing.T) { //nolint:paralleltest // shares one apiserver
		err := tryCreate(c, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "plain", Namespace: optionalNS},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:1"}}},
		})
		if err != nil {
			t.Fatalf("a pod outside a mandatory namespace was refused: %v", err)
		}
	})
}

type podChange struct {
	name        string
	change      func(*corev1.Pod)
	subresource bool
	allowed     bool
}

func withDebugger(sc *corev1.SecurityContext, target string) func(*corev1.Pod) {
	return func(p *corev1.Pod) {
		debugger := debugContainer("debugger", sc)
		debugger.TargetContainerName = target
		p.Spec.EphemeralContainers = append(p.Spec.EphemeralContainers, debugger)
	}
}

func runningPodChanges() []podChange {
	hardened := dropping("NET_ADMIN", "NET_RAW")
	general := &corev1.SecurityContext{Capabilities: &corev1.Capabilities{
		Add: []corev1.Capability{"SYS_PTRACE"}, Drop: []corev1.Capability{"NET_ADMIN", "NET_RAW"},
	}}

	return []podChange{
		{"a label change", func(p *corev1.Pod) { p.Labels["tier"] = "front" }, false, true},
		{"a later release of the sidecar", sidecarImage("ghcr.io/g0lab/g0efilter:v0.12.0"), false, true},
		{"a release of the sidecar from before the floor", sidecarImage(preFloorSidecar), false, false},
		{"another sidecar image", sidecarImage("quay.io/g0lab/g0efilter:v0.12.0"), false, false},
		{"a hardened debug container", withDebugger(hardened, ""), true, true},
		{"a debug container keeping NET_RAW", withDebugger(nil, ""), true, false},
		{"the general profile's SYS_PTRACE", withDebugger(general, ""), true, false},
		{"a debug container targeting the sidecar", withDebugger(hardened, g0webhook.ContainerName), true, false},
	}
}

func dryRunUpdate(c client.Client, current *corev1.Pod, subresource bool) error {
	if subresource {
		options := &client.SubResourceUpdateOptions{
			UpdateOptions: client.UpdateOptions{DryRun: []string{metav1.DryRunAll}},
		}

		debug := c.SubResource("ephemeralcontainers")

		return debug.Update(context.Background(), current, options) //nolint:wrapcheck // compared as text
	}

	return c.Update(context.Background(), current, client.DryRunAll) //nolint:wrapcheck // compared as text
}

// After admission only the sidecar's image and the debug containers can change.
//
//nolint:paralleltest // starts a real apiserver and etcd
func TestTheMandatoryPolicyGuardsChangesToARunningPod(t *testing.T) {
	c := startPolicyEnvtest(t)

	running := injectedPod(t)

	err := c.Create(context.Background(), running)
	if err != nil {
		t.Fatalf("create the pod: %v", err)
	}

	for _, tc := range runningPodChanges() {
		t.Run(tc.name, func(t *testing.T) { //nolint:paralleltest // shares one apiserver
			current := &corev1.Pod{}

			err := c.Get(context.Background(), client.ObjectKeyFromObject(running), current)
			if err != nil {
				t.Fatalf("read the pod: %v", err)
			}

			tc.change(current)

			err = dryRunUpdate(c, current, tc.subresource)
			if tc.allowed && err != nil {
				t.Fatalf("refused: %v", err)
			}

			if !tc.allowed && !refusedByThePolicy(err) {
				t.Fatalf("not refused by the policy: %v", err)
			}
		})
	}
}

// Kubernetes runs the digest whatever the tag claims, so only a listed one shows the release.
//
//nolint:paralleltest // starts a real apiserver and etcd
func TestTheMandatoryPolicyHoldsTheSidecarToTheListedDigests(t *testing.T) {
	listed, other := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	c := startPolicyEnvtest(t, "sha256:"+strings.Repeat("c", 64), listed)

	for name, tc := range map[string]struct {
		image    string
		admitted bool
	}{
		"a listed digest":              {"docker.io/g0lab/g0efilter:v0.12.0@" + listed, true},
		"another digest, newer tag":    {"docker.io/g0lab/g0efilter:v9.9.9@" + other, false},
		"a tag alone":                  {floorSidecar, false},
		"a listed digest, another's":   {"quay.io/g0lab/g0efilter:v0.12.0@" + listed, false},
		"a listed digest, too old tag": {preFloorSidecar + "@" + listed, false},
	} {
		t.Run(name, func(t *testing.T) { //nolint:paralleltest // shares one apiserver
			subject := injectedPod(t)
			sidecarOf(subject).Image = tc.image

			err := tryCreate(c, subject)
			if tc.admitted && err != nil || !tc.admitted && !refusedByThePolicy(err) {
				t.Errorf("admitted %v, want %v: %v", err == nil, tc.admitted, err)
			}
		})
	}
}
