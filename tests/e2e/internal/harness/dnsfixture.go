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

// buildDNSFixture compiles the fixture statically, for an image with no C library.
func buildDNSFixture(t *testing.T, out string) {
	t.Helper()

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
