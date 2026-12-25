package harness

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
)

const (
	dnsFixtureDir     = "/fixture"
	dnsFixturePort    = "5353"
	dnsFixtureHTTP    = "8080"
	dnsFixtureReady   = "dnsfixture.ready"
	dnsFixtureBuild   = 5 * time.Minute
	dnsFixtureRecords = "records"
)

// DNSFixture is a DNS server on a stack's network, for a phase to make the agent's
// upstream, answering from the records the phase last wrote and serving HTTP on IP.
type DNSFixture struct {
	IP        string
	dir       string
	image     string
	container *testcontainers.DockerContainer
}

// StartDNSFixture builds tests/e2e/internal/dnsfixture and runs it beside s, from the
// image the stack's sink runs, so the suite needs no image of its own for it.
func StartDNSFixture(t *testing.T, s *Stack) *DNSFixture {
	t.Helper()

	dir := t.TempDir()

	// Docker mounts the directory itself, so only its own mode reaches the fixture's user.
	err := os.Chmod(dir, 0o755) //nolint:gosec // read by the container user
	if err != nil {
		t.Fatalf("chmod %s: %v", dir, err)
	}

	buildDNSFixture(t, filepath.Join(dir, "dnsfixture"))
	writeHostFile(t, filepath.Join(dir, dnsFixtureRecords), "")

	f := &DNSFixture{dir: dir, image: imageOf(t, s.NotifySink)}
	f.container = f.start(t, s, false, ":"+dnsFixturePort, ":"+dnsFixtureHTTP)
	f.IP = IPOf(t, f.container)

	return f
}

// ServeInAgent runs a second fixture in the agent's network namespace, answering on
// port, a listener no rule of the agent's guards.
func (f *DNSFixture) ServeInAgent(t *testing.T, s *Stack, port string) {
	t.Helper()

	f.start(t, s, true, ":"+port)
}

// ServeHTTPInAgent runs a second fixture in the agent's network namespace, serving
// HTTP on httpPort, a listener no rule of the agent's guards.
func (f *DNSFixture) ServeHTTPInAgent(t *testing.T, s *Stack, dnsPort, httpPort string) {
	t.Helper()

	f.start(t, s, true, ":"+dnsPort, ":"+httpPort)
}

// Dial reports whether a TCP connection to addr opens from the fixture's own network
// namespace, another host on the stack's network.
func (f *DNSFixture) Dial(t *testing.T, addr string) (bool, string) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), execTimeout)
	defer cancel()

	res := Exec(ctx, f.container, dnsFixtureDir+"/dnsfixture", "dial", addr)
	if res.Err != nil {
		t.Fatalf("exec %v: %v (output: %s)", res.Command, res.Err, res.Output)
	}

	return res.ExitCode == 0, res.Output
}

// testerFixture copies the fixture's binary into the workload, for checks that must
// run as the workload's own traffic, and returns its path there.
func (s *Stack) testerFixture(t *testing.T) string {
	t.Helper()

	const inTester = "/tmp/dnsfixture"

	binary := filepath.Join(t.TempDir(), "dnsfixture")
	buildDNSFixture(t, binary)

	ctx, cancel := context.WithTimeout(context.Background(), execTimeout)
	defer cancel()

	err := s.Tester.CopyFileToContainer(ctx, binary, inTester, 0o755)
	if err != nil {
		t.Fatalf("copy the DNS fixture into the tester: %v", err)
	}

	return inTester
}

// PipelinedResponses sends one GET per host on a single connection to addr from the
// workload, and returns the status of each response that came back.
func (s *Stack) PipelinedResponses(t *testing.T, addr string, hosts ...string) ([]string, string) {
	t.Helper()

	res := s.ExecTester(t, append([]string{s.testerFixture(t), "pipeline", addr}, hosts...)...)
	if res.ExitCode != 0 {
		t.Fatalf("pipelined requests to %s: exit %d: %s", addr, res.ExitCode, res.Output)
	}

	var statuses []string

	for line := range strings.SplitSeq(res.Output, "\n") {
		if status, ok := strings.CutPrefix(strings.TrimSpace(line), "response "); ok {
			statuses = append(statuses, status)
		}
	}

	return statuses, res.Output
}

// TCPDNSAnswers asks server for qname's A records over TCP from the workload, and
// returns the addresses answered; ok is false when no reply came back.
func (s *Stack) TCPDNSAnswers(t *testing.T, server, qname string) (bool, []string, string) {
	t.Helper()

	res := s.ExecTester(t, s.testerFixture(t), "query-tcp", server, qname)

	var addrs []string

	for line := range strings.SplitSeq(res.Output, "\n") {
		if addr, ok := strings.CutPrefix(strings.TrimSpace(line), "A "); ok {
			addrs = append(addrs, addr)
		}
	}

	return res.ExitCode == 0, addrs, res.Output
}

// Upstream is the fixture's DNS address, for a policy's runtime dnsUpstreams.
func (f *DNSFixture) Upstream() string {
	return net.JoinHostPort(f.IP, dnsFixturePort)
}

// URL is the fixture's HTTP server, which a workload reaches only once the agent
// has opened IP.
func (f *DNSFixture) URL() string {
	return "http://" + net.JoinHostPort(f.IP, dnsFixtureHTTP) + "/"
}

// WriteRecords replaces the fixture's records, in the format its package documents;
// it rereads them for every query.
func (f *DNSFixture) WriteRecords(t *testing.T, records ...string) {
	t.Helper()

	writeHostFile(t, filepath.Join(f.dir, dnsFixtureRecords), strings.Join(records, "\n")+"\n")
}

// Query asks server for name's A records from the fixture's own network namespace,
// another host on the stack's network, and reports whether any reply came back.
func (f *DNSFixture) Query(t *testing.T, server, name string) (bool, string) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), execTimeout)
	defer cancel()

	res := Exec(ctx, f.container, dnsFixtureDir+"/dnsfixture", "query", server, name)
	if res.Err != nil {
		t.Fatalf("exec %v: %v (output: %s)", res.Command, res.Err, res.Output)
	}

	return res.ExitCode == 0, res.Output
}

func (f *DNSFixture) start(t *testing.T, s *Stack, inAgent bool, addrs ...string) *testcontainers.DockerContainer {
	t.Helper()

	return startCompanion(t, s, companion{
		image: f.image, entrypoint: dnsFixtureDir + "/dnsfixture",
		cmd:   append([]string{"serve", dnsFixtureDir + "/" + dnsFixtureRecords}, addrs...),
		binds: []string{f.dir + ":" + dnsFixtureDir + ":ro"}, ready: dnsFixtureReady, alias: "dnsfixture",
		inAgent: inAgent,
	})
}

// buildDNSFixture puts the fixture at out: the one E2E_DNSFIXTURE names, which CI builds
// once, or else compiled here, statically, for an image with no C library.
func buildDNSFixture(t *testing.T, out string) {
	t.Helper()

	if built := Env("E2E_DNSFIXTURE", ""); built != "" {
		copyDNSFixture(t, built, out)

		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), dnsFixtureBuild)
	defer cancel()

	//nolint:gosec // the go tool, building this module's own package
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", out, "./internal/dnsfixture")
	cmd.Dir = RepoPath("tests", "e2e")

	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")

	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build the DNS fixture: %v\n%s", err, output)
	}
}

func copyDNSFixture(t *testing.T, built, out string) {
	t.Helper()

	binary, err := os.ReadFile(built) //nolint:gosec // the caller's own prebuilt fixture
	if err == nil {
		err = os.WriteFile(out, binary, 0o755) //nolint:gosec // run by the container user
	}

	if err != nil {
		t.Fatalf("copy the prebuilt DNS fixture: %v", err)
	}
}
