package e2e_test

import (
	"testing"
	"time"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

// TestPhase15FileCapabilities covers the shipped image's privilege model: the agent
// gets CAP_NET_ADMIN from its binary's file capability, the grants binary none.
func TestPhase15FileCapabilities(t *testing.T) {
	t.Parallel()

	mode := harness.ModeFromEnv(t)
	if mode != harness.FilterModeHTTPS {
		t.Skipf("file-capabilities phase runs once, in the https lane (got %s)", mode)
	}

	image := harness.ProductionImage()

	tests := []struct {
		name       string
		entrypoint []string
		cmd        []string
		caps       []string
		user       string
		security   []string
		wantText   []string
		wantAbsent []string
		wantFails  bool
	}{
		{
			name:     "the image default user programs nftables without root",
			caps:     []string{"NET_ADMIN"},
			wantText: []string{"euid=65532", "net_admin: effective=true", "can program nftables"},
			// NET_ADMIN is the only capability the image needs now; a regression that
			// reintroduced the privilege drop would run as root instead.
			wantAbsent: []string{"euid=0"},
		},
		{
			// allowPrivilegeEscalation=false in Kubernetes sets the same flag, and
			// must not stop the kernel applying the binary's file capabilities.
			name:     "no-new-privileges does not strip the file capabilities",
			caps:     []string{"NET_ADMIN"},
			security: []string{"no-new-privileges"},
			wantText: []string{"euid=65532", "can program nftables"},
		},
		{
			// Not the shipped configuration, but an explicit --user 0 override must
			// keep working for anyone who still runs the agent as root.
			name:     "an explicit root user still works",
			caps:     []string{"NET_ADMIN"},
			user:     "0:0",
			wantText: []string{"euid=0", "can program nftables"},
		},
		{
			// cap_net_admin=eip makes the kernel refuse the exec outright, which is
			// the fail-closed outcome: no container, so no unfiltered traffic.
			name:      "without NET_ADMIN the container refuses to start",
			caps:      nil,
			wantText:  []string{"not permitted"},
			wantFails: true,
		},
		{
			// The approver and relay run from this image with no capabilities, so
			// their binary must carry no file capability for the kernel to refuse.
			name:       "the grants binary starts with no capabilities",
			entrypoint: []string{harness.GrantsEntrypoint},
			cmd:        []string{"version"},
			caps:       nil,
			security:   []string{"no-new-privileges"},
			wantText:   []string{"g0efilter-grants v"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cmd := tc.cmd
			if cmd == nil {
				cmd = []string{"caps"}
			}

			res := harness.RunOneShot(t, harness.OneShot{
				Image:       image,
				Entrypoint:  tc.entrypoint,
				Cmd:         cmd,
				CapAdd:      tc.caps,
				User:        tc.user,
				SecurityOpt: tc.security,
			})

			for _, want := range tc.wantText {
				if !res.Contains(want) {
					t.Errorf("expected %q in output:\n%s", want, res.Output)
				}
			}

			for _, absent := range tc.wantAbsent {
				if res.Contains(absent) {
					t.Errorf("unexpected %q in output:\n%s", absent, res.Output)
				}
			}

			if tc.wantFails && res.Succeeded() {
				t.Errorf("expected a non-zero exit, got 0:\n%s", res.Output)
			}

			if !tc.wantFails && !res.Succeeded() {
				t.Errorf("expected a zero exit, got %d:\n%s", res.ExitCode, res.Output)
			}
		})
	}
}

// TestPhase23ProductionImage runs the shipped image, which has no shell or nft, so it
// asserts only through traffic, logs, the notification sink and the binary itself.
func TestPhase23ProductionImage(t *testing.T) {
	t.Parallel()

	mode := harness.ModeFromEnv(t)

	cfg := harness.NotifyConfig(t, mode)
	cfg.AgentImage = harness.ProductionImage()

	s := harness.StartStack(t, cfg)

	if image, _ := s.AgentContainerState(t); image != cfg.AgentImage {
		t.Fatalf("agent runs %q, want the production image %q", image, cfg.AgentImage)
	}

	mark := s.AgentLogMark(t)

	s.AssertAllowed(t, "https://probe.g0lab.com")
	s.AssertBlocked(t, "https://denied.g0lab.com")

	t.Run("a block alerts every notification service", func(t *testing.T) {
		waitForAlertDeliveries(t, s, "denied.g0lab.com")

		s.AssertNoAgentEvent(t, mark, harness.EventMatcher{Event: "notification.target_failed"}, time.Second)
	})

	t.Run("a live policy reload takes effect", func(t *testing.T) {
		s.WritePolicyAndWait(t, `---
allowlist:
  domains:
    - 'denied.g0lab.com'
`)

		s.AssertAllowed(t, "https://denied.g0lab.com")
		s.AssertBlocked(t, "https://probe.g0lab.com")
	})

	t.Run("the image's healthcheck passes", func(t *testing.T) {
		res := s.ExecAgent(t, "/app/g0efilter", "healthcheck")
		if res.ExitCode != 0 {
			t.Errorf("healthcheck exit=%d output=%q", res.ExitCode, res.Output)
		}

		harness.Eventually(t, time.Minute, time.Second, func() (bool, string) {
			_, health := s.AgentContainerState(t)

			return health == "healthy", "Docker reports health=" + health
		})
	})
}
