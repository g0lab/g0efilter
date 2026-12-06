package harness

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	tcexec "github.com/testcontainers/testcontainers-go/exec"
)

const sidecarPollInterval = 250 * time.Millisecond

// NodeExec runs a command on the k3s node itself, outside every pod, as an operator
// or the container runtime would.
func (c *K3sCluster) NodeExec(t *testing.T, command ...string) string {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), kubectlTimeout)
	defer cancel()

	code, reader, err := c.container.Exec(ctx, command, tcexec.Multiplexed())
	if err != nil {
		t.Fatalf("node exec %v: %v", command, err)
	}

	out, _ := io.ReadAll(reader)
	if code != 0 {
		t.Fatalf("node exec %v: exit %d: %s", command, code, out)
	}

	return string(out)
}

// FreezeSidecar stops a pod's restartable init container's process from the node with
// SIGSTOP, runs probe while it can neither serve nor change the rules, then resumes it.
// Kubelet restarts a sidecar that exits, and without a liveness probe leaves one that
// is stopped alone, so the window lasts exactly as long as the probe.
func (c *K3sCluster) FreezeSidecar(t *testing.T, namespace, pod, container string, probe func(t *testing.T)) {
	t.Helper()

	status := func(field string) string {
		return strings.TrimSpace(c.Get(t, namespace, "pod", pod,
			fmt.Sprintf("{.status.initContainerStatuses[?(@.name=='%s')].%s}", container, field)))
	}

	ready := func() (bool, string) { return status("ready") == "true", container + " is not ready" }

	Eventually(t, readinessTimeout, sidecarPollInterval, ready)

	restarts := status("restartCount")
	id := strings.TrimPrefix(status("containerID"), "containerd://")
	pid := strings.TrimSpace(c.NodeExec(t, "crictl", "inspect", "--output", "go-template",
		"--template", "{{.info.pid}}", id))

	c.NodeExec(t, "kill", "-STOP", pid)

	t.Cleanup(func() { _, _, _ = c.container.Exec(context.Background(), []string{"kill", "-CONT", pid}) })

	state := strings.Fields(c.NodeExec(t, "cat", "/proc/"+pid+"/stat"))
	if len(state) < 3 || state[2] != "T" {
		t.Fatalf("%s's process %s is not stopped: %v", container, pid, state)
	}

	probe(t)

	if status("restartCount") != restarts {
		t.Errorf("%s restarted while frozen, so the probe may have met a new agent", container)
	}

	c.NodeExec(t, "kill", "-CONT", pid)

	Eventually(t, readinessTimeout, sidecarPollInterval, ready)
}
