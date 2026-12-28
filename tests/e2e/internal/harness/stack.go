package harness

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/compose"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	agentService      = "g0efilter"
	testerService     = "tester"
	notifySinkService = "notify-sink"

	startupTimeout  = 3 * time.Minute
	shutdownTimeout = 45 * time.Second
)

// NotifySinkURLs address the sink by service name, so reaching it needs a DNS lookup.
// Both land on the message CGI because busybox httpd runs CGI only under /cgi-bin/.
// ntfy's topic sits behind a base path, which shoutrrr 0.25 publishes to as
// /cgi-bin/message/ and earlier versions as /cgi-bin/message/alerts.
const NotifySinkURLs = "gotify://notify-sink:8080/cgi-bin/" + NotifySinkGotifyToken + "?disabletls=yes&useheader=yes " +
	"ntfy://notify-sink:8080/cgi-bin/message/alerts?disabletls=yes"

// NotifySinkGotifyToken passes shoutrrr's Gotify format check; the sink records it.
const NotifySinkGotifyToken = "Aaa.bbb.ccc.ddd" //nolint:gosec // A test fixture, not a credential.

const notifySinkLog = "/tmp/received.txt"

// Stack is a running three-container g0efilter deployment.
type Stack struct {
	Config  StackConfig
	Compose compose.ComposeStack

	Agent      *testcontainers.DockerContainer
	Tester     *testcontainers.DockerContainer
	NotifySink *testcontainers.DockerContainer

	PolicyFile string

	shared        bool
	ownsPolicyDir bool

	// mu serializes tests that share this stack. Two tests writing different
	// policies to one agent would silently invalidate each other, so sharing and
	// parallelism are reconciled by handing the stack to one test at a time.
	mu sync.Mutex
	// owner is the test currently holding mu, so its subtests can re-enter.
	owner   string
	ownerMu sync.Mutex
}

//nolint:gochecknoglobals // one cache per test binary, torn down by ShutdownShared
var (
	sharedMu     sync.Mutex
	sharedStacks = map[string]*Stack{}
)

// Shared reuses an interchangeable stack until ShutdownShared runs.
// Use StartStack when a test changes stack-level state.
func Shared(t *testing.T, cfg StackConfig) *Stack {
	t.Helper()

	s := sharedStack(t, cfg)

	// acquire blocks on the stack's own lock, so it must not hold sharedMu.
	s.acquire(t)

	return s
}

// sharedStack defers the unlock: start can t.Fatalf, which would otherwise leave
// every later Shared caller blocked until the suite times out.
func sharedStack(t *testing.T, cfg StackConfig) *Stack {
	t.Helper()

	key := cfg.fingerprint()

	sharedMu.Lock()
	defer sharedMu.Unlock()

	if s, ok := sharedStacks[key]; ok {
		t.Logf("reusing shared stack (mode=%s)", cfg.Mode)

		return s
	}

	s := start(t, cfg, true)
	sharedStacks[key] = s

	return s
}

// ShutdownShared tears down every cached stack. Call it from TestMain after
// m.Run; shared stacks deliberately outlive the tests that started them.
func ShutdownShared() {
	sharedMu.Lock()
	defer sharedMu.Unlock()

	for key, s := range sharedStacks {
		s.down()
		delete(sharedStacks, key)
	}
}

// StartStack starts a stack dedicated to one test and tears it down afterwards.
func StartStack(t *testing.T, cfg StackConfig) *Stack {
	t.Helper()

	s := start(t, cfg, false)

	t.Cleanup(func() {
		if t.Failed() {
			s.DumpDiagnostics(t)
		}

		s.down()
	})

	return s
}

func start(t *testing.T, cfg StackConfig, shared bool) *Stack {
	t.Helper()

	ownsPolicyDir := cfg.PolicyDir == ""
	if cfg.PolicyDir == "" {
		dir, err := newPolicyDir()
		if err != nil {
			t.Fatalf("policy dir: %v", err)
		}

		cfg.PolicyDir = dir
	}

	// The agent creates its health socket file at startup, so the directory comes first.
	if cfg.HealthSocket {
		mkdirShared(t, filepath.Join(cfg.PolicyDir, healthDirInPolicy))
	}

	// The agent refuses to start without a policy file, so seed one before Up.
	policyFile := filepath.Join(cfg.PolicyDir, "policy.yaml")

	err := writePolicyFile(policyFile, BaselinePolicy)
	if err != nil {
		t.Fatalf("seed policy: %v", err)
	}

	stack, err := compose.NewDockerComposeWith(
		compose.StackIdentifier("g0efilter-e2e-"+randomID()),
		compose.WithStackFiles(cfg.composeFiles(t)...),
	)
	if err != nil {
		t.Fatalf("create compose stack: %v", err)
	}

	s := &Stack{
		Config:        cfg,
		Compose:       stack,
		PolicyFile:    policyFile,
		shared:        shared,
		ownsPolicyDir: ownsPolicyDir,
	}

	ctx, cancel := context.WithTimeout(context.Background(), startupTimeout)
	defer cancel()

	// The agent's own healthcheck needs no shell, so it also gates the shell-less production image.
	err = stack.
		WithEnv(cfg.composeEnv()).
		WaitForService(agentService,
			wait.ForExec([]string{"/app/g0efilter", "healthcheck"}).
				WithStartupTimeout(90*time.Second).
				WithPollInterval(time.Second)).
		Up(ctx, compose.Wait(true), compose.RemoveOrphans(true))
	if err != nil {
		s.abandon(t)
		t.Fatalf("start compose stack (mode=%s): %v", cfg.Mode, err)
	}

	s.Agent = serviceContainer(ctx, t, stack, agentService)
	s.Tester = serviceContainer(ctx, t, stack, testerService)
	s.NotifySink = serviceContainer(ctx, t, stack, notifySinkService)

	return s
}

func (c StackConfig) composeEnv() map[string]string {
	return map[string]string{
		"E2E_POLICY_DIR":     c.PolicyDir,
		"FILTER_MODE":        string(c.Mode),
		"DEFAULT_ACTION":     c.DefaultAction,
		"LEARNING_MODE":      strconv.FormatBool(c.LearningMode),
		"ENFORCE":            c.Enforce,
		"NOTIFICATION_URLS":  c.NotifyURLs,
		"E2E_NOTIFY_IGNORE":  c.NotifyIgnore,
		"GRANTS_PATH":        c.GrantsPath,
		"HEALTH_SOCKET_PATH": c.healthSocketPath(),
		"E2E_AGENT_DNS":      c.AgentDNS,
		"G0EFILTER_IMAGE":    c.AgentImage,
		"E2E_TESTER_IMAGE":   c.TesterImage,
		// Docker reads a limit of 0 as none.
		"E2E_AGENT_MEMORY_LIMIT": cmp.Or(c.AgentMemoryLimit, "0"),
	}
}

func (c StackConfig) healthSocketPath() string {
	if c.HealthSocket {
		return HealthSocketInAgent
	}

	return ""
}

// Shared reports whether the stack is reused.
func (s *Stack) Shared() bool {
	return s.shared
}

func serviceContainer(
	ctx context.Context, t *testing.T, stack compose.ComposeStack, name string,
) *testcontainers.DockerContainer {
	t.Helper()

	c, err := stack.ServiceContainer(ctx, name)
	if err != nil {
		t.Fatalf("service container %q: %v", name, err)
	}

	return c
}

// composeFiles is compose.test.yaml, plus the override that sets the agent's
// resolver when the stack asks for one.
func (c StackConfig) composeFiles(t *testing.T) []string {
	t.Helper()

	files := []string{composeFile(t, "compose.test.yaml")}
	if c.AgentDNS != "" {
		files = append(files, composeFile(t, "compose.agent-dns.yaml"))
	}

	return files
}

func composeFile(t *testing.T, name string) string {
	t.Helper()

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the harness source directory")
	}

	path := filepath.Join(filepath.Dir(thisFile), "..", "..", name)

	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatalf("resolve compose file: %v", err)
	}

	return abs
}

func randomID() string {
	buf := make([]byte, 6)
	_, _ = rand.Read(buf)

	return hex.EncodeToString(buf)
}

func writePolicyFile(path string, policy string) error {
	tmp := path + ".tmp"

	err := os.WriteFile(tmp, []byte(policy), 0o666) //nolint:gosec // agent rewrites it as the container UID
	if err != nil {
		return fmt.Errorf("write policy: %w", err)
	}

	err = os.Chmod(tmp, 0o666) //nolint:gosec // override the host umask for the container UID
	if err != nil {
		return fmt.Errorf("chmod policy: %w", err)
	}

	err = os.Rename(tmp, path)
	if err != nil {
		return fmt.Errorf("replace policy: %w", err)
	}

	return nil
}

// NotificationsReceived returns the sink's CGI log, or "" before the first delivery.
func (s *Stack) NotificationsReceived(t *testing.T) string {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res := Exec(ctx, s.NotifySink, "cat", notifySinkLog)
	if res.ExitCode != 0 {
		return ""
	}

	return res.Output
}

// acquire gives t exclusive use of the stack until it finishes. Subtests of the
// current owner re-enter without blocking; anything else waits its turn.
func (s *Stack) acquire(t *testing.T) {
	t.Helper()

	s.ownerMu.Lock()
	if ownsTest(s.owner, t.Name()) {
		s.ownerMu.Unlock()

		return
	}
	s.ownerMu.Unlock()

	s.mu.Lock()

	s.ownerMu.Lock()
	s.owner = t.Name()
	s.ownerMu.Unlock()

	t.Cleanup(func() {
		if t.Failed() {
			s.DumpDiagnostics(t)
		}

		s.ownerMu.Lock()
		s.owner = ""
		s.ownerMu.Unlock()
		s.mu.Unlock()
	})
}

func ownsTest(owner, name string) bool {
	return owner != "" && (name == owner || strings.HasPrefix(name, owner+"/"))
}

// abandon reports and removes a stack that failed to start, which no cleanup owns
// yet; an agent that exited early is still found, with its exit code and log.
func (s *Stack) abandon(t *testing.T) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), logFetchTimeout)
	agent, err := s.Compose.ServiceContainer(ctx, agentService)

	cancel()

	if err == nil {
		s.Agent = agent
	} else {
		t.Logf("no %s container to diagnose: %v", agentService, err)
	}

	s.DumpDiagnostics(t)
	s.down()
}

func (s *Stack) down() {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	_ = s.Compose.Down(ctx, compose.RemoveOrphans(true), compose.RemoveVolumes(true))
	s.removePolicyDir()
}

func (s *Stack) removePolicyDir() {
	if s.ownsPolicyDir {
		_ = os.RemoveAll(s.Config.PolicyDir)
	}
}
