package webhook

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// SECURITY: every container in the pod shares the sidecar's network namespace.
// NET_RAW lets one forge DNS replies over loopback, which dns-strict would trust,
// and on Linux 5.17+ set SO_MARK and guess the sidecar's bypass mark; NET_ADMIN
// rewrites the rules outright. The runtimes grant NET_RAW by default, so the
// webhook drops both from every other container, and refuses a container that a
// drop cannot contain: a privileged one, or one that asks for them back.
//
//nolint:gochecknoglobals // the one list the webhook, its tests, the docs and the admission policy agree on
var workloadDroppedCapabilities = []corev1.Capability{"NET_ADMIN", "NET_RAW"}

// SECURITY: SYS_ADMIN and BPF can attach programs that set the bypass mark or redirect
// packets past the rules; SYS_MODULE and SYS_RAWIO reach the kernel itself. No runtime
// grants them by default, so a container that adds one is refused, not stripped.
//
//nolint:gochecknoglobals // the one list the webhook and its tests agree on
var kernelRefusedCapabilities = []corev1.Capability{"BPF", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO"}

// SECURITY: where the pod shares one process namespace, or the host's, a
// container with SYS_PTRACE can trace the agent and act with its NET_ADMIN. The
// agent is not dumpable, so without SYS_PTRACE even the same user cannot.
//
//nolint:gochecknoglobals // the one list the webhook and its tests agree on
var sharedPIDRefusedCapabilities = []corev1.Capability{"SYS_PTRACE"}

var errUnfilterableContainer = errors.New("g0efilter cannot filter this pod")

// hardenContainers drops workloadDroppedCapabilities from every container but the
// sidecar, or explains which one makes the pod impossible to filter.
func hardenContainers(spec *corev1.PodSpec) error {
	refused := refusedCapabilities(spec)

	for idx := range spec.InitContainers {
		container := &spec.InitContainers[idx]
		if container.Name == ContainerName {
			continue
		}

		err := hardenSecurityContext(&container.SecurityContext, refused, "init container", container.Name)
		if err != nil {
			return err
		}
	}

	for idx := range spec.Containers {
		container := &spec.Containers[idx]
		if container.Name == ContainerName {
			continue
		}

		err := hardenSecurityContext(&container.SecurityContext, refused, "container", container.Name)
		if err != nil {
			return err
		}
	}

	return nil
}

// hardenEphemeralContainers covers the ones added since old: the API server refuses
// any change to an ephemeral container that already exists.
func hardenEphemeralContainers(spec *corev1.PodSpec, old []corev1.EphemeralContainer) error {
	existing := make(map[string]bool, len(old))
	for _, container := range old {
		existing[container.Name] = true
	}

	refused := refusedCapabilities(spec)

	for idx := range spec.EphemeralContainers {
		container := &spec.EphemeralContainers[idx]
		if existing[container.Name] {
			continue
		}

		// Sharing the sidecar's process namespace, with the SYS_PTRACE kubectl debug
		// adds, would let it trace the agent and act with its NET_ADMIN.
		if container.TargetContainerName == ContainerName {
			return fmt.Errorf("%w: ephemeral container %q targets the %s sidecar, whose process it could trace",
				errUnfilterableContainer, container.Name, ContainerName)
		}

		err := hardenSecurityContext(&container.SecurityContext, refused, "ephemeral container", container.Name)
		if err != nil {
			return err
		}
	}

	return nil
}

// refusedCapabilities lists what no container but the sidecar may add to the pod.
func refusedCapabilities(spec *corev1.PodSpec) []corev1.Capability {
	refused := slices.Concat([]corev1.Capability{"ALL"}, workloadDroppedCapabilities, kernelRefusedCapabilities)

	if (spec.ShareProcessNamespace != nil && *spec.ShareProcessNamespace) || spec.HostPID {
		refused = append(refused, sharedPIDRefusedCapabilities...)
	}

	return refused
}

func hardenSecurityContext(target **corev1.SecurityContext, refused []corev1.Capability, kind, name string) error {
	if *target == nil {
		*target = &corev1.SecurityContext{}
	}

	sc := *target

	err := refuseUncontainable(sc, refused, kind, name)
	if err != nil {
		return err
	}

	if sc.Capabilities == nil {
		sc.Capabilities = &corev1.Capabilities{}
	}

	sc.Capabilities.Drop = withBypassDropped(sc.Capabilities.Drop)

	return nil
}

func refuseUncontainable(sc *corev1.SecurityContext, refused []corev1.Capability, kind, name string) error {
	if sc.Privileged != nil && *sc.Privileged {
		return fmt.Errorf("%w: %s %q is privileged, which no capability drop can contain",
			errUnfilterableContainer, kind, name)
	}

	if sc.Capabilities == nil {
		return nil
	}

	for _, added := range sc.Capabilities.Add {
		capability := canonicalCapability(added)
		if !slices.Contains(refused, capability) {
			continue
		}

		if slices.Contains(sharedPIDRefusedCapabilities, capability) {
			return fmt.Errorf("%w: %s %q adds %s in a pod that shares its process namespace, "+
				"so it could trace the %s sidecar", errUnfilterableContainer, kind, name, added, ContainerName)
		}

		return fmt.Errorf("%w: %s %q adds %s, which would let it bypass the filter",
			errUnfilterableContainer, kind, name, added)
	}

	return nil
}

// SECURITY: withBypassDropped appends whichever of workloadDroppedCapabilities drop
// lacks, leaving a drop of ALL as it is. A drop counts only as the plain name, in
// any case: Kubernetes takes names without CAP_ and containerd prefixes it, so a
// "CAP_NET_RAW" or "CAP_ALL" drop may remove nothing.
func withBypassDropped(drop []corev1.Capability) []corev1.Capability {
	dropped := make(map[corev1.Capability]bool, len(drop))
	for _, capability := range drop {
		dropped[corev1.Capability(strings.ToUpper(string(capability)))] = true
	}

	if dropped["ALL"] {
		return drop
	}

	for _, capability := range workloadDroppedCapabilities {
		if !dropped[capability] {
			drop = append(drop, capability)
		}
	}

	return drop
}

// canonicalCapability reads an added capability as permissively as any runtime
// might, so "net_raw" and "CAP_NET_RAW" are both refused.
func canonicalCapability(capability corev1.Capability) corev1.Capability {
	return corev1.Capability(strings.TrimPrefix(strings.ToUpper(string(capability)), "CAP_"))
}
