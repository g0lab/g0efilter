package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

const (
	// agentResolver is a public resolver the test gives the agent, so Docker's embedded
	// resolver forwards to it from the container's own network namespace.
	agentResolver = "9.9.9.9"
	// dockerName is an alias only Docker's embedded resolver knows (compose.agent-dns.yaml).
	dockerName = "notify-sink.e2e.internal"
)

// A Docker host whose resolver is not a loopback stub makes Docker's embedded resolver
// forward from the container's namespace. Names must still resolve and filter as usual.
func TestPhase26DockerResolver(t *testing.T) {
	t.Parallel()

	mode := harness.ModeFromEnv(t)

	cfg := harness.BaselineConfig(t, mode)
	cfg.AgentDNS = agentResolver
	s := harness.StartStack(t, cfg)

	resolv := s.ExecAgent(t, "cat", "/etc/resolv.conf")
	if !strings.Contains(resolv.Output, "ExtServers: ["+agentResolver+"]") {
		t.Fatalf("Docker no longer records the upstream it forwards to from the namespace:\n%s", resolv.Output)
	}

	// https opens the upstream on port 53; the DNS modes send it the queries Docker
	// forwards, which would otherwise loop back through 127.0.0.11.
	started, field := harness.EventMatcher{Event: "dns.docker_namespace_upstreams"}, "upstreams"
	if mode == harness.FilterModeHTTPS {
		started, field = harness.EventMatcher{Event: "policy.cluster_resolver_allowed"}, "resolvers"
	}

	event := s.WaitForAgentEvent(t, harness.LogMark{}, started, 30*time.Second)
	if !strings.Contains(event.Field(field), agentResolver) {
		t.Fatalf("%s names %q, want Docker's upstream %s", started.Event, event.Field(field), agentResolver)
	}

	s.WritePolicyAndWait(t, `---
allowlist:
  domains:
    - 'probe.g0lab.com'
    - '`+dockerName+`'
`)

	// The workload's own queries still reach Docker's embedded resolver.
	s.AssertUDPDNSAnswer(t, "127.0.0.11", dockerName)

	s.AssertAllowed(t, "https://probe.g0lab.com")
	s.AssertBlocked(t, "https://denied.g0lab.com")

	// The resolver is open on port 53 alone: DNS-over-HTTPS to it stays blocked.
	if mode == harness.FilterModeHTTPS {
		s.AssertBlocked(t, "https://"+agentResolver)
	}
}
