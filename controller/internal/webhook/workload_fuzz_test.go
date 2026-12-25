package webhook_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/g0lab/g0efilter/controller/api/v1alpha1"
	g0webhook "github.com/g0lab/g0efilter/controller/internal/webhook"
	corev1 "k8s.io/api/core/v1"
)

// podBytes decodes fuzz input into pod shapes; exhausted input reads as zeros.
type podBytes struct{ data []byte }

func (b *podBytes) next() byte {
	if len(b.data) == 0 {
		return 0
	}

	value := b.data[0]
	b.data = b.data[1:]

	return value
}

func (b *podBytes) capabilities(names []corev1.Capability) []corev1.Capability {
	count := int(b.next() % 4)
	out := make([]corev1.Capability, 0, count)

	for range count {
		out = append(out, names[int(b.next())%len(names)])
	}

	return out
}

func (b *podBytes) securityContext(names []corev1.Capability) *corev1.SecurityContext {
	shape := b.next()
	if shape%5 == 0 {
		return nil
	}

	sc := &corev1.SecurityContext{}

	switch shape % 3 {
	case 1:
		sc.Privileged = new(false)
	case 2:
		sc.Privileged = new(shape&0x40 != 0)
	}

	if shape&0x80 != 0 {
		sc.Capabilities = &corev1.Capabilities{Add: b.capabilities(names), Drop: b.capabilities(names)}
	}

	return sc
}

// mayAdd reports whether some runtime could read name as capability: they upper-case
// it, and some strip a CAP_ prefix.
func mayAdd(name, capability corev1.Capability) bool {
	upper := strings.ToUpper(string(name))

	return upper == string(capability) || upper == "CAP_"+string(capability)
}

// surelyDrops reports whether every runtime removes capability for this drop entry.
func surelyDrops(name, capability corev1.Capability) bool {
	return strings.EqualFold(string(name), string(capability))
}

// mayHold models the runtime conservatively: an add any runtime might honor grants,
// and only a drop every runtime honors removes.
func mayHold(sc *corev1.SecurityContext, capability corev1.Capability, byDefault bool) bool {
	if sc == nil {
		return byDefault
	}

	if sc.Privileged != nil && *sc.Privileged {
		return true
	}

	if sc.Capabilities == nil {
		return byDefault
	}

	if slices.ContainsFunc(sc.Capabilities.Add, func(name corev1.Capability) bool {
		return mayAdd(name, capability) || mayAdd(name, "ALL")
	}) {
		return true
	}

	if slices.ContainsFunc(sc.Capabilities.Drop, func(name corev1.Capability) bool {
		return surelyDrops(name, capability) || surelyDrops(name, "ALL")
	}) {
		return false
	}

	return byDefault
}

// assertCannotBypass fails if a workload container could rewrite the rules, forge
// packets, or trace the agent where processes are shared.
func assertCannotBypass(t *testing.T, kind, name string, sc *corev1.SecurityContext, sharedPID bool) {
	t.Helper()

	// Runtimes grant NET_RAW by default, and some configurations more, so both count.
	for _, capability := range []corev1.Capability{"NET_ADMIN", "NET_RAW"} {
		if mayHold(sc, capability, true) {
			t.Fatalf("admitted %s %q, which may hold %s: %+v", kind, name, capability, sc)
		}
	}

	// No runtime grants these by default, so only an add counts.
	for _, capability := range []corev1.Capability{"BPF", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO"} {
		if mayHold(sc, capability, false) {
			t.Fatalf("admitted %s %q, which may hold %s: %+v", kind, name, capability, sc)
		}
	}

	if sharedPID && mayHold(sc, "SYS_PTRACE", false) {
		t.Fatalf("admitted %s %q with SYS_PTRACE in a pod that shares processes: %+v", kind, name, sc)
	}
}

func spellings(extra string) []corev1.Capability {
	return []corev1.Capability{
		corev1.Capability(extra), "NET_ADMIN", "NET_RAW", "net_raw", "Net_Admin", "CAP_NET_RAW",
		"cap_net_admin", "CAP_CAP_NET_RAW", "ALL", "all", "CAP_ALL", "SYS_PTRACE", "sys_ptrace",
		"CAP_SYS_PTRACE", "CHOWN", "SYS_ADMIN", "cap_bpf", " NET_RAW",
	}
}

// The webhook refuses a pod or admits it with the sidecar first and no other container
// able to hold NET_ADMIN or NET_RAW, nor SYS_PTRACE where the pod shares processes.
func FuzzAnAdmittedPodLeavesNoWorkloadContainerAbleToBypassTheFilter(f *testing.F) {
	f.Add([]byte{0x00, 0x81, 0x00, 0x01, 0x00, 0x00, 0x00}, "CAP_ALL")
	f.Add([]byte{0x00, 0x81, 0x00, 0x01, 0x00, 0x00, 0x00}, "CAP_NET_RAW")
	f.Add([]byte{0x01, 0x81, 0x01, 0x0b, 0x00, 0x00, 0x00}, "")
	f.Add([]byte{0x04, 0x01, 0x02, 0x81, 0x00, 0x01, 0x0a}, "")
	f.Add([]byte{0x07, 0x02, 0x81, 0x01, 0x0d, 0x01, 0x09, 0x01, 0xc2}, "cap_sys_ptrace")

	f.Fuzz(func(t *testing.T, layout []byte, extra string) {
		input := &podBytes{data: layout}
		names := spellings(extra)
		flags := input.next()
		sharedPID := flags&0x03 != 0

		injector := newInjector(t, policy("web", map[string]string{"app": "web"}, v1alpha1.SidecarSpec{}))

		if flags&0x04 != 0 {
			fuzzDebugContainers(t, injector, input, names, flags)

			return
		}

		subject := pod(map[string]string{"app": "web"}, nil)
		subject.Spec.ShareProcessNamespace = new(flags&0x01 != 0)
		subject.Spec.HostPID = flags&0x02 != 0
		subject.Spec.Containers[0].SecurityContext = input.securityContext(names)

		for idx := range int(input.next() % 3) {
			subject.Spec.Containers = append(subject.Spec.Containers, corev1.Container{
				Name: "c" + strconv.Itoa(idx), Image: "app:1", SecurityContext: input.securityContext(names),
			})
		}

		for idx := range int(input.next() % 3) {
			subject.Spec.InitContainers = append(subject.Spec.InitContainers, corev1.Container{
				Name: "i" + strconv.Itoa(idx), Image: "setup:1", SecurityContext: input.securityContext(names),
			})
		}

		response, patched := admit(t, injector, subject)
		if !response.Allowed {
			return
		}

		if patched == nil || len(patched.Spec.InitContainers) == 0 ||
			patched.Spec.InitContainers[0].Name != g0webhook.ContainerName {
			t.Fatalf("admitted a selected pod without the sidecar first: %+v", patched)
		}

		for _, container := range patched.Spec.InitContainers[1:] {
			assertCannotBypass(t, "init container", container.Name, container.SecurityContext, sharedPID)
		}

		for _, container := range patched.Spec.Containers {
			assertCannotBypass(t, "container", container.Name, container.SecurityContext, sharedPID)
		}
	})
}

func fuzzDebugContainers(t *testing.T, injector *g0webhook.Injector, input *podBytes,
	names []corev1.Capability, flags byte,
) {
	t.Helper()

	old := filteredPod()
	old.Spec.ShareProcessNamespace = new(flags&0x01 != 0)
	old.Spec.HostPID = flags&0x02 != 0

	updated := old.DeepCopy()
	targets := []string{"", "app", g0webhook.ContainerName}

	for idx := range 1 + int(input.next()%2) {
		debug := debugContainer("debug"+strconv.Itoa(idx), nil)
		debug.TargetContainerName = targets[int(input.next())%len(targets)]
		debug.SecurityContext = input.securityContext(names)
		updated.Spec.EphemeralContainers = append(updated.Spec.EphemeralContainers, debug)
	}

	response, patched := admitEphemeral(t, injector, old, updated)
	if !response.Allowed {
		return
	}

	// No patch means the debug containers already met the rules as submitted.
	if patched == nil {
		patched = updated
	}

	for _, debug := range patched.Spec.EphemeralContainers {
		if debug.TargetContainerName == g0webhook.ContainerName {
			t.Fatalf("admitted debug container %q targeting the sidecar", debug.Name)
		}

		assertCannotBypass(t, "debug container", debug.Name, debug.SecurityContext, flags&0x03 != 0)
	}
}
