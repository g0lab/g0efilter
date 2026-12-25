package webhook_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/g0lab/g0efilter/controller/api/v1alpha1"
	g0webhook "github.com/g0lab/g0efilter/controller/internal/webhook"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

func dropping(capabilities ...corev1.Capability) *corev1.SecurityContext {
	return &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Drop: capabilities}}
}

func adding(capabilities ...corev1.Capability) *corev1.SecurityContext {
	return &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: capabilities}}
}

func privileged() *corev1.SecurityContext {
	return &corev1.SecurityContext{Privileged: new(true)}
}

func dropsOf(container corev1.Container) []corev1.Capability {
	if container.SecurityContext == nil || container.SecurityContext.Capabilities == nil {
		return nil
	}

	return container.SecurityContext.Capabilities.Drop
}

func named(containers []corev1.Container, name string) corev1.Container {
	idx := slices.IndexFunc(containers, func(c corev1.Container) bool { return c.Name == name })
	if idx < 0 {
		return corev1.Container{}
	}

	return containers[idx]
}

// Every container but the sidecar loses NET_RAW and NET_ADMIN, merged into its drops;
// a CAP_-prefixed drop does not count, as a runtime may read it as no capability.
func TestInjectionDropsNetRawAndNetAdminFromEveryWorkloadContainer(t *testing.T) {
	t.Parallel()

	subject := pod(map[string]string{"app": "web"}, nil)
	subject.Spec.InitContainers = []corev1.Container{{Name: "setup", Image: "setup:1", SecurityContext: dropping("CHOWN")}}
	subject.Spec.Containers = append(subject.Spec.Containers,
		corev1.Container{Name: "lean", Image: "lean:1", SecurityContext: dropping("all")},
		corev1.Container{Name: "half", Image: "half:1", SecurityContext: dropping("CAP_NET_RAW")},
		corev1.Container{Name: "prefixed", Image: "prefixed:1", SecurityContext: dropping("CAP_ALL")},
	)

	injector := newInjector(t, policy("web", map[string]string{"app": "web"}, v1alpha1.SidecarSpec{}))

	response, patched := admit(t, injector, subject)
	if patched == nil {
		t.Fatalf("the pod was not patched: %v", response.Result)
	}

	want := map[string][]corev1.Capability{
		"app":      {"NET_ADMIN", "NET_RAW"},
		"lean":     {"all"},
		"half":     {"CAP_NET_RAW", "NET_ADMIN", "NET_RAW"},
		"prefixed": {"CAP_ALL", "NET_ADMIN", "NET_RAW"},
		"setup":    {"CHOWN", "NET_ADMIN", "NET_RAW"},
	}

	for name, drops := range want {
		container := named(slices.Concat(patched.Spec.InitContainers, patched.Spec.Containers), name)
		if !slices.Equal(dropsOf(container), drops) {
			t.Errorf("%s drops %v, want %v", name, dropsOf(container), drops)
		}
	}

	sidecar := named(patched.Spec.InitContainers, g0webhook.ContainerName)
	if !slices.Equal(dropsOf(sidecar), []corev1.Capability{"ALL"}) ||
		!slices.Equal(sidecar.SecurityContext.Capabilities.Add, []corev1.Capability{"NET_ADMIN"}) {
		t.Errorf("the sidecar's capabilities changed: %+v", sidecar.SecurityContext.Capabilities)
	}
}

// A drop cannot contain a privileged container or one that adds the capabilities
// back, so admission refuses the pod rather than inject a filter it can bypass.
func TestInjectionRefusesContainersADropCannotContain(t *testing.T) {
	t.Parallel()

	tests := map[string]func(*corev1.Pod){
		"a privileged container":       func(p *corev1.Pod) { p.Spec.Containers[0].SecurityContext = privileged() },
		"a container adding NET_RAW":   func(p *corev1.Pod) { p.Spec.Containers[0].SecurityContext = adding("NET_RAW") },
		"a container adding net_admin": func(p *corev1.Pod) { p.Spec.Containers[0].SecurityContext = adding("net_admin") },
		"a container adding CAP_NET_RAW": func(p *corev1.Pod) {
			p.Spec.Containers[0].SecurityContext = adding("CAP_NET_RAW")
		},
		"a container adding ALL":       func(p *corev1.Pod) { p.Spec.Containers[0].SecurityContext = adding("ALL") },
		"a container adding BPF":       func(p *corev1.Pod) { p.Spec.Containers[0].SecurityContext = adding("BPF") },
		"a container adding SYS_RAWIO": func(p *corev1.Pod) { p.Spec.Containers[0].SecurityContext = adding("SYS_RAWIO") },
		"a container adding cap_sys_admin": func(p *corev1.Pod) {
			p.Spec.Containers[0].SecurityContext = adding("cap_sys_admin")
		},
		"an init container adding SYS_MODULE": func(p *corev1.Pod) {
			p.Spec.InitContainers = []corev1.Container{{Name: "setup", Image: "setup:1", SecurityContext: adding("SYS_MODULE")}}
		},
		"a privileged init container": func(p *corev1.Pod) {
			p.Spec.InitContainers = []corev1.Container{{Name: "setup", Image: "setup:1", SecurityContext: privileged()}}
		},
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			subject := pod(map[string]string{"app": "web"}, nil)
			mutate(subject)

			injector := newInjector(t, policy("web", map[string]string{"app": "web"}, v1alpha1.SidecarSpec{}))

			response, _ := admit(t, injector, subject)
			if response.Allowed {
				t.Fatal("the pod was admitted")
			}

			if message := response.Result.Message; !strings.Contains(message, "cannot filter this pod") {
				t.Errorf("message %q does not say why", message)
			}
		})
	}
}

// admitEphemeral runs the handler for kubectl debug's update of the
// ephemeralcontainers subresource, from old to updated.
func admitEphemeral(
	t *testing.T,
	injector *g0webhook.Injector,
	old, updated *corev1.Pod,
) (admission.Response, *corev1.Pod) {
	t.Helper()

	oldRaw, err := json.Marshal(old)
	if err != nil {
		t.Fatalf("marshal old pod: %v", err)
	}

	raw, err := json.Marshal(updated)
	if err != nil {
		t.Fatalf("marshal pod: %v", err)
	}

	response := injector.Handle(context.Background(), admission.Request{
		AdmissionRequest: admissionv1.AdmissionRequest{
			Namespace:   testNS,
			Operation:   admissionv1.Update,
			SubResource: "ephemeralcontainers",
			Object:      runtime.RawExtension{Raw: raw, Object: nil},
			OldObject:   runtime.RawExtension{Raw: oldRaw, Object: nil},
		},
	})

	if !response.Allowed || len(response.Patches) == 0 {
		return response, nil
	}

	return response, applyPatches(t, raw, response)
}

func filteredPod(ephemeral ...corev1.EphemeralContainer) *corev1.Pod {
	subject := pod(map[string]string{"app": "web"}, nil)
	subject.Spec.InitContainers = []corev1.Container{{Name: g0webhook.ContainerName, Image: testImage}}
	subject.Spec.EphemeralContainers = ephemeral

	return subject
}

func debugContainer(name string, sc *corev1.SecurityContext) corev1.EphemeralContainer {
	return corev1.EphemeralContainer{EphemeralContainerCommon: corev1.EphemeralContainerCommon{
		Name: name, Image: "busybox:1", SecurityContext: sc,
	}}
}

// A debug container joins the pod's network namespace too, so it is hardened like
// the rest; the ones already there cannot change and are left alone.
func TestEphemeralContainersInAFilteredPodAreHardened(t *testing.T) {
	t.Parallel()

	old := filteredPod(debugContainer("earlier", nil))
	updated := filteredPod(debugContainer("earlier", nil), debugContainer("debugger", nil))

	response, patched := admitEphemeral(t, newInjector(t), old, updated)
	if patched == nil {
		t.Fatalf("the debug container was not hardened: %v", response.Result)
	}

	containers := patched.Spec.EphemeralContainers
	if drops := containers[1].SecurityContext.Capabilities.Drop; !slices.Equal(drops, []corev1.Capability{
		"NET_ADMIN", "NET_RAW",
	}) {
		t.Errorf("the new debug container drops %v, want NET_ADMIN and NET_RAW", drops)
	}

	if containers[0].SecurityContext != nil {
		t.Errorf("an existing debug container was changed: %+v", containers[0].SecurityContext)
	}
}

// kubectl debug's sysadmin and netadmin profiles hand back what the drop takes
// away, and a target of the sidecar shares its processes, so all are refused.
func TestEphemeralContainersThatCouldBypassTheFilterAreRefused(t *testing.T) {
	t.Parallel()

	targeting := debugContainer("debugger", nil)
	targeting.TargetContainerName = g0webhook.ContainerName

	for name, debugger := range map[string]corev1.EphemeralContainer{
		"sysadmin profile":      debugContainer("debugger", privileged()),
		"netadmin profile":      debugContainer("debugger", adding("NET_ADMIN", "NET_RAW")),
		"adding SYS_ADMIN":      debugContainer("debugger", adding("SYS_ADMIN")),
		"targeting the sidecar": targeting,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			response, _ := admitEphemeral(t, newInjector(t), filteredPod(), filteredPod(debugger))
			if response.Allowed {
				t.Fatal("the debug container was admitted")
			}
		})
	}
}

func TestEphemeralContainersInAnUnfilteredPodAreLeftAlone(t *testing.T) {
	t.Parallel()

	plain := pod(map[string]string{"app": "web"}, nil)
	updated := pod(map[string]string{"app": "web"}, nil)
	updated.Spec.EphemeralContainers = []corev1.EphemeralContainer{debugContainer("debugger", privileged())}

	response, patched := admitEphemeral(t, newInjector(t), plain, updated)
	if !response.Allowed || patched != nil {
		t.Errorf("an unfiltered pod's debug container was touched: allowed=%v patched=%v", response.Allowed, patched)
	}
}

func sharingProcesses(subject *corev1.Pod) *corev1.Pod {
	subject.Spec.ShareProcessNamespace = new(true)

	return subject
}

// In one process namespace a container with SYS_PTRACE could trace the agent and
// act with its NET_ADMIN, so the pod is refused; the host's counts too.
func TestInjectionRefusesSysPtraceWhereTheProcessNamespaceIsShared(t *testing.T) {
	t.Parallel()

	tests := map[string]func(*corev1.Pod){
		"a container adding SYS_PTRACE": func(p *corev1.Pod) {
			sharingProcesses(p).Spec.Containers[0].SecurityContext = adding("SYS_PTRACE")
		},
		"a container adding cap_sys_ptrace": func(p *corev1.Pod) {
			sharingProcesses(p).Spec.Containers[0].SecurityContext = adding("cap_sys_ptrace")
		},
		"an init container adding SYS_PTRACE in a host PID pod": func(p *corev1.Pod) {
			p.Spec.HostPID = true
			p.Spec.InitContainers = []corev1.Container{{Name: "setup", Image: "setup:1", SecurityContext: adding("SYS_PTRACE")}}
		},
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			subject := pod(map[string]string{"app": "web"}, nil)
			mutate(subject)

			injector := newInjector(t, policy("web", map[string]string{"app": "web"}, v1alpha1.SidecarSpec{}))

			response, _ := admit(t, injector, subject)
			if response.Allowed {
				t.Fatal("the pod was admitted")
			}

			if message := response.Result.Message; !strings.Contains(message, "could trace the g0efilter sidecar") {
				t.Errorf("message %q does not say why", message)
			}
		})
	}
}

// SYS_PTRACE reaches only the container's own processes unless they are shared,
// and sharing alone gives no container a way into the agent.
func TestInjectionAdmitsSysPtraceOrSharingAlone(t *testing.T) {
	t.Parallel()

	tests := map[string]func(*corev1.Pod){
		"SYS_PTRACE in its own process namespace": func(p *corev1.Pod) {
			p.Spec.Containers[0].SecurityContext = adding("SYS_PTRACE")
		},
		"a shared process namespace without SYS_PTRACE": func(p *corev1.Pod) { sharingProcesses(p) },
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			subject := pod(map[string]string{"app": "web"}, nil)
			mutate(subject)

			injector := newInjector(t, policy("web", map[string]string{"app": "web"}, v1alpha1.SidecarSpec{}))

			response, patched := admit(t, injector, subject)
			if patched == nil {
				t.Fatalf("the pod was not injected: %v", response.Result)
			}
		})
	}
}

// kubectl debug's general profile adds SYS_PTRACE: refused where the pod shares its
// processes, admitted, and hardened, where it does not.
func TestDebugContainersWithSysPtraceAreRefusedOnlyWhereProcessesAreShared(t *testing.T) {
	t.Parallel()

	general := debugContainer("debugger", adding("SYS_PTRACE"))

	shared, sharedWithDebugger := sharingProcesses(filteredPod()), sharingProcesses(filteredPod(general))

	response, _ := admitEphemeral(t, newInjector(t), shared, sharedWithDebugger)
	if response.Allowed {
		t.Error("a SYS_PTRACE debug container was admitted to a pod that shares its processes")
	}

	response, patched := admitEphemeral(t, newInjector(t), filteredPod(), filteredPod(general))
	if patched == nil {
		t.Fatalf("a SYS_PTRACE debug container was refused in a pod that shares nothing: %v", response.Result)
	}
}
