package harness

import (
	"context"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
)

const companionStartup = 60 * time.Second

// companion runs beside a stack with no capabilities and a read-only root, in the
// agent's network namespace as a pod's containers share it, or on the stack's network.
type companion struct {
	image      string
	entrypoint string
	cmd        []string
	env        map[string]string
	binds      []string
	// ready is a log line the container prints once it serves.
	ready   string
	alias   string
	inAgent bool
}

func startCompanion(t *testing.T, s *Stack, spec companion) *testcontainers.DockerContainer {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), companionStartup)
	defer cancel()

	opts := []testcontainers.ContainerCustomizer{
		testcontainers.WithEntrypoint(spec.entrypoint),
		testcontainers.WithCmd(spec.cmd...),
		testcontainers.WithEnv(spec.env),
		testcontainers.WithWaitStrategy(wait.ForLog(spec.ready).WithStartupTimeout(companionStartup)),
		testcontainers.WithConfigModifier(func(cfg *container.Config) {
			cfg.User = "65532:65532"
			// The agent image's healthcheck execs the agent, which cannot start without NET_ADMIN.
			cfg.Healthcheck = &container.HealthConfig{Test: []string{"NONE"}}
		}),
		testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) {
			if spec.inAgent {
				hc.NetworkMode = container.NetworkMode("container:" + s.Agent.GetContainerID())
			}

			hc.CapDrop = []string{"ALL"}
			hc.SecurityOpt = []string{"no-new-privileges"}
			hc.ReadonlyRootfs = true
			hc.Binds = spec.binds
		}),
	}

	if !spec.inAgent {
		opts = append(opts, network.WithNetworkName([]string{spec.alias}, stackNetwork(ctx, t, s)))
	}

	c, err := testcontainers.Run(ctx, spec.image, opts...)
	if c != nil {
		t.Cleanup(func() {
			if t.Failed() {
				t.Logf("%s %v logs:\n%s", spec.entrypoint, spec.cmd, oneShotLogs(t, c))
			}

			stopCtx, stop := context.WithTimeout(context.Background(), 30*time.Second)
			defer stop()

			_ = c.Terminate(stopCtx)
		})
	}

	if err != nil {
		t.Fatalf("start %s %v: %v", spec.entrypoint, spec.cmd, err)
	}

	return c
}

// IPOf is a stack container's address on the stack's network.
func IPOf(t *testing.T, c *testcontainers.DockerContainer) string {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ip, err := c.ContainerIP(ctx)
	if err != nil || ip == "" {
		t.Fatalf("the address of %s: %q, %v", c.GetContainerID(), ip, err)
	}

	return ip
}

// imageOf is the image a running container was started from.
func imageOf(t *testing.T, c *testcontainers.DockerContainer) string {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	info, err := c.Inspect(ctx)
	if err != nil || info.Config == nil {
		t.Fatalf("inspect %s: %v", c.GetContainerID(), err)
	}

	return info.Config.Image
}
