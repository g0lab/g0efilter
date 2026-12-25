package e2e_test

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

const (
	reloadChurnRounds = 4
	refusalTimeout    = 45 * time.Second
)

func churnPolicy(round int) string {
	return `---
allowlist:
  ips:
    - '1.1.1.1'
  domains:
    - 'probe.g0lab.com'
    - 'churn` + strconv.Itoa(round) + `.example.com'
`
}

func TestPhase21Resilience(t *testing.T) {
	t.Parallel()

	mode := harness.ModeFromEnv(t)
	s := harness.StartStack(t, harness.BaselineConfig(t, mode))

	mark := s.AgentLogMark(t)

	sendHostileInput(t, s, mode)
	churnPolicyReloads(t, s)
	refusePolicies(t, s)

	s.AssertAllowed(t, "https://probe.g0lab.com")
	s.AssertBlocked(t, "https://denied.g0lab.com")

	assertProcessSurvived(t, s, mark)
}

// hostilePayload is malformed input to one of the agent's parsers, as printf reads it.
type hostilePayload struct {
	proto, bytes string
	// answered means the DNS proxy replies, with an error, rather than dropping it.
	answered bool
}

func hostilePayloads() []hostilePayload {
	return []hostilePayload{
		// Truncated, then oversized extensions.
		{"https", `\x16\x03\x01\xff\xff\x01`, false},
		{"https", `\x16\x03\x01\x00\x05\x01\x00\xff\xfa\x00`, false},
		// An empty request line, an unterminated header block, then binary.
		{"http", `\r\n\r\n`, false},
		{"http", `GET / HTTP/1.1\r\nHost: `, false},
		{"http", `\x00\x01\x02\x03\xff\xfe\xfd`, false},
		// A header with no question, two bytes, then an overlong label.
		{"dns", `\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00`, true},
		{"dns", `\x00\x00`, false},
		{"dns", `\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xff`, true},
	}
}

func sendHostileInput(t *testing.T, s *harness.Stack, mode harness.FilterMode) {
	t.Helper()

	const rounds = 3

	to := map[string]string{
		"https": "nc -w2 probe.g0lab.com 443", "http": "nc -w2 probe.g0lab.com 80", "dns": "nc -u -w2 1.1.1.1 53",
	}
	sent := map[string]int{}

	// Together, as each waits out its own timeout for an answer that never comes, and each
	// printing how many bytes came back.
	var together strings.Builder

	for _, payload := range hostilePayloads() {
		fmt.Fprintf(&together, "(echo \"%s $(printf '%s' | %s 2>/dev/null | wc -c)\") & ",
			payload.proto, payload.bytes, to[payload.proto])

		sent[payload.proto] += rounds
		if payload.answered {
			sent["answered"] += rounds
		}
	}

	mark := s.AgentLogMark(t)
	answered := 0

	for range rounds {
		answered += dnsAnswers(s.ExecTester(t, "sh", "-lc", together.String()+"wait").Output)
	}

	assertHostileInputWasParsed(t, s, mode, mark, sent, answered)

	s.ExecTester(t, "sh", "-lc",
		"for i in $(seq 1 20); do nc -w1 -z probe.g0lab.com 443 >/dev/null 2>&1 || true; done")
}

// dnsAnswers counts the DNS payloads that got at least a header back.
func dnsAnswers(output string) int {
	answers := 0

	for line := range strings.Lines(output) {
		size, isDNS := strings.CutPrefix(strings.TrimSpace(line), "dns ")

		bytes, err := strconv.Atoi(strings.TrimSpace(size))
		if isDNS && err == nil && bytes >= 12 {
			answers++
		}
	}

	return answers
}

// assertHostileInputWasParsed fails when the agent never saw the payloads, which would
// make surviving them mean nothing. Each mode proxies, and so parses, its own protocols.
func assertHostileInputWasParsed(
	t *testing.T, s *harness.Stack, mode harness.FilterMode, mark harness.LogMark, sent map[string]int, answered int,
) {
	t.Helper()

	if mode != harness.FilterModeHTTPS {
		if answered != sent["answered"] {
			t.Errorf("the DNS proxy answered %d of %d malformed queries it should refuse", answered, sent["answered"])
		}

		return
	}

	for proto, event := range map[string]string{"https": "https.peek_failed", "http": "http.blocked"} {
		harness.Eventually(t, 15*time.Second, 500*time.Millisecond, func() (bool, string) {
			seen := s.AgentEventCountSince(t, mark, harness.EventMatcher{Event: event})

			return seen >= sent[proto], fmt.Sprintf("%d %s events for %d malformed payloads", seen, event, sent[proto])
		})
	}
}

func churnPolicyReloads(t *testing.T, s *harness.Stack) {
	t.Helper()

	for round := range reloadChurnRounds {
		s.WritePolicyAndWait(t, churnPolicy(round))

		s.ExecTester(t, "sh", "-lc",
			"for i in 1 2 3; do (nc -w1 -z probe.g0lab.com 443 >/dev/null 2>&1 || true) & done; wait")
	}

	s.ResetPolicy(t)
}

// refusePolicies writes policies the agent must refuse whole: one that does not
// parse, and one where a bad entry sits beside an allowed one it must not apply.
func refusePolicies(t *testing.T, s *harness.Stack) {
	t.Helper()

	refused := []string{
		"allowlist: [\n",
		"---\nallowlist:\n  domains:\n    - 'probe.g0lab.com'\n    - 'denied.g0lab.com'\n    - 'exa mple.com'\n",
	}

	for _, policy := range refused {
		mark := s.AgentLogMark(t)

		s.WritePolicy(t, policy)
		s.WaitForAgentEvent(t, mark, harness.EventMatcher{Event: "policy.reload_failed"}, refusalTimeout)

		s.AssertBlocked(t, "https://denied.g0lab.com")
		s.AssertAllowed(t, "https://probe.g0lab.com")
	}

	failures, _ := harness.MetricValue(s.Metrics(t), "g0efilter_policy_reloads_total",
		map[string]string{"result": "failure"})
	if failures < float64(len(refused)) {
		t.Errorf("g0efilter_policy_reloads_total{result=\"failure\"} = %v after %d refused policies",
			failures, len(refused))
	}

	// The agent never applied a refused policy, so the baseline still in force would
	// not reload; a policy it has not applied yet shows it recovers.
	s.WritePolicyAndWait(t, harness.BaselinePolicy+"# recovered\n")

	if applied, _ := harness.MetricValue(s.Metrics(t), "g0efilter_policy_reloads_total",
		map[string]string{"result": "success"}); applied < 1 {
		t.Errorf("g0efilter_policy_reloads_total{result=\"success\"} = %v after a policy applied", applied)
	}
}

func assertProcessSurvived(t *testing.T, s *harness.Stack, mark harness.LogMark) {
	t.Helper()

	running, restarts := s.AgentHealth(t)
	if !running || restarts > 0 {
		t.Errorf("agent did not survive: running=%v restarts=%d", running, restarts)
	}

	if n := s.AgentEventCountSince(t, mark, harness.EventMatcher{Event: "panic.recovered"}); n > 0 {
		t.Errorf("%d panic(s) reached a goroutine boundary; see the agent log for the stack", n)
	}

	for _, event := range []string{"dns.listen_udp_error", "dns.listen_tcp_error", "tcp.listen_error"} {
		if n := s.AgentEventCountSince(t, mark, harness.EventMatcher{Event: event}); n > 0 {
			t.Errorf("%d %s event(s): a listener failed to rebind after a reload", n, event)
		}
	}

	if n := s.AgentEventCountSince(t, mark, harness.EventMatcher{Event: "*.exited_unexpectedly"}); n > 0 {
		t.Errorf("%d service(s) exited unexpectedly", n)
	}
}

func TestPhase22CleanShutdown(t *testing.T) {
	t.Parallel()

	mode := harness.ModeFromEnv(t)
	s := harness.StartStack(t, harness.BaselineConfig(t, mode))

	s.AssertAllowed(t, "https://probe.g0lab.com")

	mark := s.AgentLogMark(t)

	res := s.ExecAgent(t, "sh", "-lc", "kill -TERM 1")
	if res.Err != nil {
		t.Fatalf("send SIGTERM: %v", res.Err)
	}

	s.WaitForAgentEvent(t, mark, harness.EventMatcher{Event: "shutdown.complete"}, 30*time.Second)

	if n := s.AgentEventCountSince(t, mark, harness.EventMatcher{Event: "shutdown.incomplete"}); n > 0 {
		t.Error("shutdown timed out waiting for its goroutines instead of joining them")
	}

	if n := s.AgentEventCountSince(t, mark, harness.EventMatcher{Event: "panic.recovered"}); n > 0 {
		t.Errorf("%d panic(s) during shutdown", n)
	}
}
