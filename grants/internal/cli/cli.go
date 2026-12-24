// Package cli parses g0efilter-grants' subcommands. Every flag also reads an
// environment variable, for containers.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/approver"
	"github.com/g0lab/g0efilter/grants/internal/client"
	"github.com/g0lab/g0efilter/grants/internal/keys"
	"github.com/g0lab/g0efilter/grants/internal/mcp"
	"github.com/g0lab/g0efilter/grants/internal/relay"
)

// Exit codes.
const (
	ExitOK      = 0
	ExitError   = 1
	ExitUsage   = 2
	ExitDenied  = 3
	ExitPending = 4
)

const (
	defaultRelayListen  = "127.0.0.1:65200"
	defaultWait         = 120 * time.Second
	defaultAdminSocket  = "/run/g0efilter-grants/admin.sock"
	defaultTokenDays    = 30
	defaultCertDays     = 90
	defaultFilterHealth = "/run/g0efilter/health.sock"
	healthTimeout       = 3 * time.Second
)

var errUsage = errors.New("usage")

// Build is the binary's release metadata.
type Build struct {
	Version, Commit, Date string
}

// streams are a command's standard input, output and error.
type streams struct {
	in       io.Reader
	out, err io.Writer
}

const usage = `g0efilter-grants: temporary egress grants for g0efilter

Usage:
  g0efilter-grants approver -config FILE      run the approval service
  g0efilter-grants relay [flags]              run one workload's relay
  g0efilter-grants mcp [-relay ADDR]          serve the agent's MCP tools on stdio
  g0efilter-grants request [flags] HOST       ask for a host and wait for the decision
  g0efilter-grants grants [-relay ADDR]       list grants in force
  g0efilter-grants admin [-socket PATH] list|approve ID|deny ID|revoke ID
  g0efilter-grants keygen -out FILE [-pub FILE]  make a signing key and its public half
  g0efilter-grants token -key FILE -issuer URL -workload NAME [-out FILE]
  g0efilter-grants selfsigned -host NAME -cert FILE -key FILE  a TLS certificate for tests
  g0efilter-grants healthcheck HOST:PORT      exit 0 when the address accepts connections
  g0efilter-grants version

Run a subcommand with -h for its flags.
`

type command func(ctx context.Context, args []string, std streams, b Build) (int, error)

func commands() map[string]command {
	ok := func(f func(context.Context, []string, streams) error) command {
		return func(ctx context.Context, args []string, std streams, _ Build) (int, error) {
			return ExitOK, f(ctx, args, std)
		}
	}

	return map[string]command{
		"approver":    ok(runApprover),
		"relay":       ok(runRelay),
		"mcp":         runMCP,
		"request":     runRequest,
		"grants":      ok(runGrants),
		"admin":       ok(runAdmin),
		"keygen":      ok(runKeygen),
		"token":       ok(runToken),
		"healthcheck": ok(runHealthcheck),
		"selfsigned":  ok(runSelfSigned),
		"version":     runVersion,
	}
}

// Run executes args and returns the process exit code.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, b Build) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		_, _ = io.WriteString(stderr, usage)

		return ExitUsage
	}

	name := strings.TrimLeft(args[0], "-")
	if name == "v" {
		name = "version"
	}

	cmd, ok := commands()[name]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "unknown subcommand %q\n\n%s", args[0], usage)

		return ExitUsage
	}

	code, err := cmd(ctx, args[1:], streams{in: stdin, out: stdout, err: stderr}, b)

	switch {
	case errors.Is(err, errUsage), errors.Is(err, flag.ErrHelp):
		return ExitUsage
	case err != nil:
		_, _ = fmt.Fprintln(stderr, "g0efilter-grants:", err)

		return ExitError
	}

	return code
}

func runVersion(_ context.Context, _ []string, std streams, b Build) (int, error) {
	_, _ = fmt.Fprintf(std.out, "g0efilter-grants v%s %s (%s)\n", b.Version, b.Commit, b.Date)

	return ExitOK, nil
}

func env(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}

	return fallback
}

// setFromEnv sets a flag from a variable, refusing one that does not parse: falling
// back to the default would hide the mistake.
func setFromEnv(fs *flag.FlagSet, flagName, variable string) error {
	value := env(variable, "")
	if value == "" {
		return nil
	}

	err := fs.Set(flagName, value)
	if err != nil {
		return fmt.Errorf("%s: %s: %w", fs.Name(), variable, err)
	}

	return nil
}

func flags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)

	return fs
}

// parse reads args into fs, reporting any mistake as a usage error.
func parse(fs *flag.FlagSet, args []string) error {
	err := fs.Parse(args)
	if err != nil {
		return errUsage
	}

	return nil
}

func jsonLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, nil))
}

func runApprover(ctx context.Context, args []string, std streams) error {
	fs := flags("approver", std.err)
	config := fs.String("config", env("GRANTS_CONFIG", "/etc/g0efilter-grants/approver.yaml"),
		"config file (GRANTS_CONFIG)")

	err := parse(fs, args)
	if err != nil {
		return err
	}

	cfg, err := approver.LoadConfig(*config)
	if err != nil {
		return fmt.Errorf("approver: %w", err)
	}

	err = approver.Run(ctx, cfg, jsonLogger(std.out))
	if err != nil {
		return fmt.Errorf("approver: %w", err)
	}

	return nil
}

func relayFlags(fs *flag.FlagSet) *relay.Config {
	var cfg relay.Config

	fs.StringVar(&cfg.ApproverURL, "approver-url", env("RELAY_APPROVER_URL", ""),
		"approval service URL (RELAY_APPROVER_URL)")
	fs.StringVar(&cfg.CAFile, "ca-file", env("RELAY_CA_FILE", ""),
		"extra CA certificates for the approval service (RELAY_CA_FILE)")
	fs.StringVar(&cfg.Workload, "workload", env("RELAY_WORKLOAD", ""), "this workload's name (RELAY_WORKLOAD)")
	fs.StringVar(&cfg.TokenFile, "token-file", env("RELAY_TOKEN_FILE", ""),
		"workload identity token file (RELAY_TOKEN_FILE)")
	fs.StringVar(&cfg.PublicKeyFile, "public-key-file", env("RELAY_PUBLIC_KEY_FILE", ""),
		"approval service grant-set public keys (RELAY_PUBLIC_KEY_FILE)")
	fs.StringVar(&cfg.GrantsPath, "grants-path", env("GRANTS_PATH", ""), "grants file g0efilter reads (GRANTS_PATH)")
	fs.StringVar(&cfg.Listen, "listen", env("RELAY_LISTEN", defaultRelayListen),
		"loopback address or unix:/path (RELAY_LISTEN)")
	fs.StringVar(&cfg.FilterHealth, "filter-health", env("RELAY_FILTER_HEALTH", defaultFilterHealth),
		"g0efilter's HEALTH_SOCKET_PATH, which confirms grants applied (RELAY_FILTER_HEALTH)")
	fs.IntVar(&cfg.MaxMinutes, "max-minutes", 0,
		"longest grant accepted (RELAY_MAX_MINUTES)")

	return &cfg
}

func runRelay(ctx context.Context, args []string, std streams) error {
	fs := flags("relay", std.err)
	cfg := relayFlags(fs)

	err := setFromEnv(fs, "max-minutes", "RELAY_MAX_MINUTES")
	if err != nil {
		return err
	}

	err = parse(fs, args)
	if err != nil {
		return err
	}

	r, err := relay.New(*cfg, jsonLogger(std.out))
	if err != nil {
		return fmt.Errorf("relay: %w", err)
	}

	err = r.Run(ctx)
	if err != nil {
		return fmt.Errorf("relay: %w", err)
	}

	return nil
}

func relayFlag(fs *flag.FlagSet) *string {
	return fs.String("relay", env("RELAY_URL", client.DefaultRelay),
		"relay address, http://host:port or unix:/path (RELAY_URL)")
}

func runMCP(ctx context.Context, args []string, std streams, b Build) (int, error) {
	fs := flags("mcp", std.err)
	addr := relayFlag(fs)
	wait := fs.Duration("wait", defaultWait, "longest a tool call waits for a decision (RELAY_WAIT)")

	err := setFromEnv(fs, "wait", "RELAY_WAIT")
	if err != nil {
		return ExitError, err
	}

	err = parse(fs, args)
	if err != nil {
		return ExitUsage, err
	}

	c, err := client.New(*addr)
	if err != nil {
		return ExitError, fmt.Errorf("mcp: %w", err)
	}

	// stdout carries protocol messages only; logs go to stderr.
	err = mcp.New(c, *wait, b.Version, jsonLogger(std.err)).Serve(ctx, std.in, std.out)
	if err != nil {
		return ExitError, fmt.Errorf("mcp: %w", err)
	}

	return ExitOK, nil
}

func runKeygen(_ context.Context, args []string, std streams) error {
	fs := flags("keygen", std.err)
	out := fs.String("out", "", "private key file to create")
	pub := fs.String("pub", "", "public key file to create (default: FILE.pub)")

	err := parse(fs, args)
	if err != nil || *out == "" {
		fs.Usage()

		return errUsage
	}

	if *pub == "" {
		*pub = *out + ".pub"
	}

	key, err := keys.Generate()
	if err == nil {
		err = keys.WritePrivate(*out, key)
	}

	if err == nil {
		err = keys.WritePublic(*pub, publicKey(key))
	}

	if err != nil {
		return fmt.Errorf("keygen: %w", err)
	}

	_, _ = fmt.Fprintf(std.out, "wrote %s (keep private) and %s (key id %s)\n", *out, *pub, keys.KeyID(publicKey(key)))

	return nil
}

func runToken(_ context.Context, args []string, std streams) error {
	fs := flags("token", std.err)
	keyFile := fs.String("key", "", "token signing key (its public half is the approver's tokenPublicKeyFile)")
	issuer := fs.String("issuer", "", "the approval service's publicUrl")
	workload := fs.String("workload", "", "workload name; the approver's workload subject")
	days := fs.Int("days", defaultTokenDays, "days until the token expires")
	out := fs.String("out", "", "file to create, readable by its owner only (default: stdout)")

	err := parse(fs, args)
	if err != nil || *keyFile == "" || *issuer == "" || *workload == "" {
		fs.Usage()

		return errUsage
	}

	key, err := keys.LoadPrivate(*keyFile)
	if err != nil {
		return fmt.Errorf("token: %w", err)
	}

	token, err := keys.IssueWorkloadToken(key, strings.TrimSuffix(*issuer, "/"), *workload,
		time.Duration(*days)*24*time.Hour, time.Now())
	if err != nil {
		return fmt.Errorf("token: %w", err)
	}

	if *out != "" {
		err = keys.WriteNew(*out, []byte(token+"\n"), 0o600)
		if err != nil {
			return fmt.Errorf("token: %w", err)
		}

		return nil
	}

	_, _ = fmt.Fprintln(std.out, token)

	return nil
}

func runSelfSigned(_ context.Context, args []string, std streams) error {
	fs := flags("selfsigned", std.err)

	var hosts []string

	fs.Func("host", "a name or address the certificate serves (repeat for more)", func(h string) error {
		hosts = append(hosts, h)

		return nil
	})

	certFile := fs.String("cert", "", "certificate file to create")
	keyFile := fs.String("key", "", "private key file to create")
	days := fs.Int("days", defaultCertDays, "days until the certificate expires")

	err := parse(fs, args)
	if err != nil || len(hosts) == 0 || *certFile == "" || *keyFile == "" {
		fs.Usage()

		return errUsage
	}

	certPEM, keyPEM, err := keys.SelfSignedTLS(hosts, time.Duration(*days)*24*time.Hour, time.Now())
	if err == nil {
		err = keys.WriteNew(*keyFile, keyPEM, 0o600)
	}

	if err == nil {
		err = keys.WriteNew(*certFile, certPEM, 0o644)
	}

	if err != nil {
		return fmt.Errorf("selfsigned: %w", err)
	}

	return nil
}

func runHealthcheck(ctx context.Context, args []string, _ streams) error {
	if len(args) != 1 {
		return errUsage
	}

	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()

	var d net.Dialer

	conn, err := d.DialContext(ctx, "tcp", args[0])
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}

	_ = conn.Close()

	return nil
}
