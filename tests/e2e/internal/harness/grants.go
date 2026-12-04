package harness

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
)

const (
	// GrantsWorkload is the workload name the e2e relay acts for.
	GrantsWorkload = "e2e-agent"
	// GrantsPathInAgent is GRANTS_PATH for a stack that runs StartGrants.
	GrantsPathInAgent = "/app/policy/grants/grants.yaml"
	// HealthSocketInAgent is HEALTH_SOCKET_PATH for a stack with HealthSocket set.
	HealthSocketInAgent = "/app/policy/" + healthDirInPolicy + "/health.sock"
	healthDirInPolicy   = "health"

	// The approval service has its own network namespace and a dotted name, so the
	// relay reaches it as it would anywhere else: resolved and filtered by the agent.
	approverName = "approver.grants.test"
	approverURL  = "https://" + approverName + ":8443"
	relayURL     = "http://127.0.0.1:65200"
	approverDir  = "/etc/approver"
	adminSocket  = approverDir + "/admin.sock"
)

// GrantsPolicy is BaselinePolicy plus the approval service, which the relay's
// own traffic needs: the agent filters it like the workload's.
const GrantsPolicy = BaselinePolicy + "    - 'tcp/" + approverName + ":8443'\n"

// GrantsEntrypoint runs the approval service and relay from the production image.
const GrantsEntrypoint = "/app/g0efilter-grants"

// GrantStatus is the part of a request's status the e2e phases read.
type GrantStatus struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	GrantID string `json:"grantId"`
	InForce bool   `json:"inForce"`
	Message string `json:"message"`
}

// Grants is an approval service on a stack's network and a relay in its agent's
// network namespace, the relay writing the grants file the agent reads.
type Grants struct {
	stack    *Stack
	approver *testcontainers.DockerContainer
	relay    *testcontainers.DockerContainer
}

// StartGrants applies GrantsPolicy, then starts the approval service and the
// relay beside a stack whose GrantsPath is GrantsPathInAgent and with
// HealthSocket set. The relay shares
// the agent's network namespace, as a pod's containers do, and reads its health
// socket; the approval service is reached by name through the filter.
func StartGrants(t *testing.T, s *Stack) *Grants {
	t.Helper()

	s.WritePolicyAndWait(t, GrantsPolicy)

	approverHost := mkdirShared(t, filepath.Join(s.Config.PolicyDir, "approver"))
	relayHost := mkdirShared(t, filepath.Join(s.Config.PolicyDir, "relay"))
	grantsHost := mkdirShared(t, filepath.Join(s.Config.PolicyDir, "grants"))

	writeSelfSignedCert(t, approverHost, relayHost)
	writeHostFile(t, filepath.Join(approverHost, "approver.yaml"), approverConfig)

	// The image's own CLI makes the keys and token, so these phases cover it too.
	grantsCLI(t, approverHost, "keygen", "-out", approverDir+"/signing.pem")
	grantsCLI(t, approverHost, "keygen", "-out", approverDir+"/token.pem")
	token := strings.TrimSpace(grantsCLI(t, approverHost, "token", "-key", approverDir+"/token.pem",
		"-issuer", approverURL, "-workload", GrantsWorkload, "-days", "1"))

	writeHostFile(t, filepath.Join(relayHost, "token"), token)
	copyHostFile(t, filepath.Join(approverHost, "signing.pem.pub"), filepath.Join(relayHost, "signing.pub"))

	g := &Grants{stack: s}

	g.approver = startGrantsContainer(t, s, []string{"approver", "-config", approverDir + "/approver.yaml"}, nil,
		[]string{approverHost + ":" + approverDir}, "grants.approver_started", false)

	g.relay = startGrantsContainer(t, s, []string{"relay"}, map[string]string{ //nolint:gosec // file paths, not secrets
		"RELAY_APPROVER_URL":    approverURL,
		"RELAY_CA_FILE":         "/etc/relay/ca.pem",
		"RELAY_WORKLOAD":        GrantsWorkload,
		"RELAY_TOKEN_FILE":      "/etc/relay/token",
		"RELAY_PUBLIC_KEY_FILE": "/etc/relay/signing.pub",
		"GRANTS_PATH":           "/app/grants/grants.yaml",
		"RELAY_FILTER_HEALTH":   "/run/g0efilter/health.sock",
	}, []string{
		relayHost + ":/etc/relay:ro", grantsHost + ":/app/grants",
		filepath.Join(s.Config.PolicyDir, healthDirInPolicy) + ":/run/g0efilter:ro",
	}, "relay.started", true)

	return g
}

const approverConfig = `publicUrl: ` + approverURL + `
listen: ':8443'
tls:
  certFile: ` + approverDir + `/tls.pem
  keyFile: ` + approverDir + `/tls.key
signingKeyFile: ` + approverDir + `/signing.pem
tokenPublicKeyFile: ` + approverDir + `/token.pem.pub
stateFile: ` + approverDir + `/state.json
adminSocket: ` + adminSocket + `
defaults:
  maxMinutes: 5
workloads:
  - name: ` + GrantsWorkload + `
    issuer: self
    subject: ` + GrantsWorkload + `
`

// mkdirShared makes a directory the containers' uid 65532 can write.
func mkdirShared(t *testing.T, dir string) string {
	t.Helper()

	err := os.MkdirAll(dir, 0o777) //nolint:gosec // shared with a container user
	if err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}

	err = os.Chmod(dir, 0o777) //nolint:gosec // shared with a container user
	if err != nil {
		t.Fatalf("chmod %s: %v", dir, err)
	}

	return dir
}

// writeHostFile writes a test fixture readable by the containers' user.
func writeHostFile(t *testing.T, path, contents string) {
	t.Helper()

	err := os.WriteFile(path, []byte(contents), 0o644) //nolint:gosec // test fixture
	if err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func copyHostFile(t *testing.T, from, to string) {
	t.Helper()

	data, err := os.ReadFile(from) //nolint:gosec // a fixture this harness wrote
	if err != nil {
		t.Fatalf("read %s: %v", from, err)
	}

	writeHostFile(t, to, string(data))
}

// writeSelfSignedCert makes the approval service's TLS key and a certificate for
// its name, which the relay trusts as its CA.
func writeSelfSignedCert(t *testing.T, approverHost, relayHost string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "g0efilter-grants e2e"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		DNSNames:              []string{approverName},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	writeHostFile(t, filepath.Join(approverHost, "tls.pem"), cert)
	writeHostFile(t, filepath.Join(approverHost, "tls.key"),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})))
	writeHostFile(t, filepath.Join(relayHost, "ca.pem"), cert)
}

func grantsCLI(t *testing.T, approverHost string, args ...string) string {
	t.Helper()

	res := RunOneShot(t, OneShot{
		Image: ProductionImage(), Entrypoint: []string{GrantsEntrypoint}, Cmd: args, User: "65532:65532",
		Binds: []string{approverHost + ":" + approverDir}, SecurityOpt: []string{"no-new-privileges"},
	})
	if !res.Succeeded() {
		t.Fatalf("g0efilter-grants %v exited %d:\n%s", args, res.ExitCode, res.Output)
	}

	return res.Output
}

// startGrantsContainer runs g0efilter-grants in the agent's network namespace,
// or else on the stack's network as approverName.
func startGrantsContainer(
	t *testing.T, s *Stack, cmd []string, env map[string]string, binds []string, ready string, inAgent bool,
) *testcontainers.DockerContainer {
	t.Helper()

	return startCompanion(t, s, companion{
		image: ProductionImage(), entrypoint: GrantsEntrypoint, cmd: cmd, env: env, binds: binds,
		ready: ready, alias: approverName, inAgent: inAgent,
	})
}

// stackNetwork is the compose network the stack's own-namespace services share.
func stackNetwork(ctx context.Context, t *testing.T, s *Stack) string {
	t.Helper()

	networks, err := s.NotifySink.Networks(ctx)
	if err != nil || len(networks) == 0 {
		t.Fatalf("the stack's network: %v (%d found)", err, len(networks))
	}

	return networks[0]
}

// Request asks the relay for host:443 from the workload, as an agent's tool does.
func (g *Grants) Request(t *testing.T, host, reason string) GrantStatus {
	t.Helper()

	body, err := json.Marshal(map[string]string{"host": host, "reason": reason})
	if err != nil {
		t.Fatal(err)
	}

	return g.relayCall(t, "-X", "POST", "-H", "Content-Type: application/json", "--data", string(body),
		relayURL+"/v1/requests")
}

// Status waits up to wait for a request to be decided and, if approved, applied.
func (g *Grants) Status(t *testing.T, id string, wait time.Duration) GrantStatus {
	t.Helper()

	return g.relayCall(t, "--max-time", strconv.Itoa(int(wait.Seconds())+15),
		relayURL+"/v1/requests/"+id+"?wait="+strconv.Itoa(int(wait.Seconds())))
}

// Approve allows a pending request for minutes, as a local administrator on the
// approval service's admin socket, which nothing in the workload can reach.
func (g *Grants) Approve(t *testing.T, id string, minutes int) {
	t.Helper()
	g.admin(t, "approve", "-minutes", strconv.Itoa(minutes), id)
}

// Deny refuses a pending request with a note for the workload.
func (g *Grants) Deny(t *testing.T, id, message string) {
	t.Helper()
	g.admin(t, "deny", "-message", message, id)
}

// Revoke withdraws a grant before it lapses.
func (g *Grants) Revoke(t *testing.T, grantID string) {
	t.Helper()
	g.admin(t, "revoke", grantID)
}

// StopRelay stops the relay as a crash would, leaving the grants file it last wrote.
func (g *Grants) StopRelay(t *testing.T) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), execTimeout)
	defer cancel()

	timeout := 5 * time.Second

	err := g.relay.Stop(ctx, &timeout)
	if err != nil {
		t.Fatalf("stop the relay: %v", err)
	}
}

// GrantsFile returns the grants file the agent reads.
func (g *Grants) GrantsFile(t *testing.T) string {
	t.Helper()

	data, err := os.ReadFile(g.grantsFilePath())
	if err != nil {
		t.Fatalf("read the grants file: %v", err)
	}

	return string(data)
}

// WriteGrantsFile replaces the grants file the agent reads, whole, as a relay does.
func (g *Grants) WriteGrantsFile(t *testing.T, contents string) {
	t.Helper()

	err := writePolicyFile(g.grantsFilePath(), contents)
	if err != nil {
		t.Fatalf("write the grants file: %v", err)
	}
}

func (g *Grants) relayCall(t *testing.T, args ...string) GrantStatus {
	t.Helper()

	res := g.stack.ExecTester(t, append([]string{"curl", "--silent", "--show-error", "--fail-with-body"}, args...)...)
	if res.ExitCode != 0 {
		t.Fatalf("relay call %v exited %d: %s", args, res.ExitCode, res.Output)
	}

	var st GrantStatus

	err := json.Unmarshal([]byte(strings.TrimSpace(res.Output)), &st)
	if err != nil {
		t.Fatalf("decode relay answer %q: %v", res.Output, err)
	}

	return st
}

func (g *Grants) admin(t *testing.T, args ...string) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), execTimeout)
	defer cancel()

	cmd := append([]string{GrantsEntrypoint, "admin", "-socket", adminSocket}, args...)

	res := Exec(ctx, g.approver, cmd...)
	if res.Err != nil || res.ExitCode != 0 {
		t.Fatalf("admin %v exited %d (%v): %s", args, res.ExitCode, res.Err, res.Output)
	}
}

func (g *Grants) grantsFilePath() string {
	return filepath.Join(g.stack.Config.PolicyDir, "grants", "grants.yaml")
}
