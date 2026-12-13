// Package g0efilter contains the g0efilter application wiring and run loop.
package g0efilter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/g0lab/g0efilter/agent/actions"
	"github.com/g0lab/g0efilter/agent/filter"
	"github.com/g0lab/g0efilter/agent/logging"
	"github.com/g0lab/g0efilter/agent/metrics"
	"github.com/g0lab/g0efilter/agent/nftables"
	"github.com/g0lab/g0efilter/agent/otlp"
	"github.com/g0lab/g0efilter/agent/policy"
	"github.com/g0lab/g0efilter/agent/recovery"
	"github.com/g0lab/g0efilter/agent/telemetry"
	"golang.org/x/sys/unix"
)

const (
	name         = "g0efilter"
	licenseYear  = "2026"
	licenseOwner = "g0lab"
	licenseType  = "MIT"

	defaultDialTimeout = 5000
	defaultIdleTimeout = 600000
	defaultMaxConns    = 4096
	filterRetryDelay   = 1 * time.Second
	retryDelay         = 5 * time.Second

	serviceStopTimeout = 10 * time.Second

	policyPollInterval = 5 * time.Second

	// fallbackPolicyPath is the directory-mount convention used by the compose examples.
	fallbackPolicyPath = "/app/policy/policy.yaml"
)

var (
	errPortConflict                = errors.New("port conflict detected")
	errUnsupportedDomainConstraint = errors.New("unsupported domain port constraint")
	errPolicyPathEmpty             = errors.New("policy path is empty")
	errInodeLinked                 = errors.New("inode still linked")
)

type policyUpdate struct {
	hash string
	pol  *policy.Policy
	done chan bool
}

// Run starts the g0efilter application and blocks until shutdown.
func Run(version, date, commit string) error {
	cfg := loadConfig()

	export, exportErr := exportConfig(cfg, version)
	hook, registry := telemetry.NewFromEnv(os.Stdout, logging.ParseLevel(cfg.logLevel), export)
	cfg = withTelemetry(cfg, hook, registry)

	lg := logging.New(cfg.logLevel, os.Stdout, logging.WithHook(hook))
	slog.SetDefault(lg)

	cfg, err := normalizeConfig(cfg, lg)
	if err != nil {
		return err
	}

	logStartupInfo(lg, cfg, version, date, commit)
	logExportInfo(lg, export, exportErr)
	logNotificationInfo(lg, cfg)

	err = preflight(cfg, lg)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh, hupCh, stopSignals := notifySignals()
	defer stopSignals()

	tracked := &group{}

	cfg = setupLearning(ctx, tracked, cfg, lg)

	pol, initialHash, err := loadInitialPolicy(ctx, cfg, lg)
	if err != nil {
		return err
	}

	cfg, err = startHealth(ctx, tracked, cfg, pol, initialHash, lg)
	if err != nil {
		return err
	}

	svc := startServiceGroup(ctx, cfg, pol, lg)
	cfg.health.applyGrantsOnceListening(pol.GrantsHash, svc.listening, svc.stopped)

	defer func() { svc.stop(lg) }()

	startNflogStream(ctx, tracked, lg)
	startMetricsServer(ctx, registry, lg)

	reloadCh := make(chan policyUpdate, 1)
	startPolicyWatcher(ctx, tracked, cfg, lg, pol, reloadCh, hupCh)

	lg.Info("startup.ready", "mode", cfg.mode, "filter_count", len(pol.AllowDomains), "grant_count", len(svc.grants))

	supervise(ctx, cancel, sigCh, reloadCh, cfg, lg, &svc)
	shutdownGracefully(lg, tracked, svc)

	return nil
}

// normalizeConfig settles the environment's settings and file locations.
func normalizeConfig(cfg config, lg *slog.Logger) (config, error) {
	cfg = normalizeMode(cfg, lg)
	cfg = normalizeBlockedTTL(cfg, lg)
	cfg.bootstrap = datapathOf(cfg)
	cfg = resolvePolicyPath(cfg, fallbackPolicyPath, lg)

	if cfg.healthSocketPath != "" && !filepath.IsAbs(cfg.healthSocketPath) {
		return cfg, fmt.Errorf("%w: %q", errHealthSocketPath, cfg.healthSocketPath)
	}

	return resolveGrantsPath(cfg, lg)
}

// HandleVersionFlag prints version info and returns true if the process should exit.
func HandleVersionFlag(args []string, version, date, commit string) bool {
	if len(args) > 1 {
		arg := args[1]
		if arg == "--version" || arg == "version" || arg == "-V" || arg == "-v" {
			printVersion(version, date, commit)

			return true
		}
	}

	return false
}

type config struct {
	policyPath           string
	grantsPath           string
	healthSocketPath     string
	httpPort             string
	httpsPort            string
	dnsPort              string
	dnsUpstreams         []string
	health               *runtimeHealth
	allowClusterResolver bool
	logLevel             string
	logFile              string
	hostname             string
	mode                 string
	defaultAction        string // bootstrap default; policy file default_action wins
	learningMode         bool
	learner              *learner
	auditMode            bool
	enforceFloor         string // ENFORCE_FLOOR: what no policy may lower enforcement below
	dnsHardening         bool
	dnsRateQPS           int
	dnsRateBurst         int
	dnsBlockedTTL        uint32
	bootstrap            datapath // the environment's datapath settings, restored when a policy drops its runtime block
	maxConns             int
	connMaxLifetime      int
	notificationURLs     string
	metrics              *metrics.Metrics
	policyErrors         policyErrorReporter
}

// notifySignals separates shutdown from SIGHUP, which asks for a reload rather
// than an exit.
func notifySignals() (chan os.Signal, chan os.Signal, func()) {
	shutdown := make(chan os.Signal, 1)
	reload := make(chan os.Signal, 1)

	signal.Notify(shutdown, os.Interrupt, unix.SIGTERM)
	signal.Notify(reload, unix.SIGHUP)

	return shutdown, reload, func() {
		signal.Stop(shutdown)
		signal.Stop(reload)
	}
}

// withTelemetry attaches the metrics registry and, when the hook records
// Kubernetes Events, the reporter for a rejected policy.
func withTelemetry(cfg config, hook logging.Hook, registry *metrics.Metrics) config {
	cfg.metrics = registry

	if reporter, ok := hook.(policyErrorReporter); ok {
		cfg.policyErrors = reporter
	}

	return cfg
}

// policyErrorReporter reports a rejected policy reload. telemetry.Shipper
// implements it; an interface keeps the reload path independent of it.
type policyErrorReporter interface {
	RecordPolicyError(ctx context.Context, cause error)
}

func loadConfig() config {
	return config{
		policyPath:           getenvDefault("POLICY_PATH", "/app/policy.yaml"),
		grantsPath:           strings.TrimSpace(getenvDefault("GRANTS_PATH", "")),
		healthSocketPath:     strings.TrimSpace(getenvDefault("HEALTH_SOCKET_PATH", "")),
		httpPort:             getenvDefault("HTTP_PORT", "65080"),
		httpsPort:            getenvDefault("HTTPS_PORT", "65443"),
		dnsPort:              getenvDefault("DNS_PORT", "65053"),
		logLevel:             getenvDefault("LOG_LEVEL", "INFO"),
		logFile:              getenvDefault("LOG_FILE", ""),
		hostname:             getenvDefault("HOSTNAME", ""),
		mode:                 strings.ToLower(getenvDefault("FILTER_MODE", "https")),
		defaultAction:        strings.ToLower(getenvDefault("DEFAULT_ACTION", policy.DefaultActionDeny)),
		learningMode:         strings.EqualFold(getenvDefault("LEARNING_MODE", "false"), "true"),
		auditMode:            strings.EqualFold(getenvDefault("ENFORCE", "block"), "audit"),
		enforceFloor:         strings.ToLower(strings.TrimSpace(getenvDefault("ENFORCE_FLOOR", ""))),
		dnsHardening:         strings.EqualFold(getenvDefault("DNS_HARDENING", "true"), "true"),
		allowClusterResolver: strings.EqualFold(getenvDefault("ALLOW_CLUSTER_RESOLVER", "true"), "true"),
		dnsRateQPS:           parseIntDefault(getenvDefault("DNS_RATE_QPS", ""), 0),
		dnsRateBurst:         parseIntDefault(getenvDefault("DNS_RATE_BURST", ""), 0),
		dnsBlockedTTL:        parseUint32Default(getenvDefault("DNS_BLOCKED_TTL", strconv.Itoa(filter.DefaultBlockedTTL)), 0),
		maxConns:             parseIntDefault(getenvDefault("MAX_CONNECTIONS", ""), defaultMaxConns),
		connMaxLifetime:      parseIntDefault(getenvDefault("CONN_MAX_LIFETIME_MS", ""), defaultIdleTimeout),
		notificationURLs:     strings.TrimSpace(getenvDefault("NOTIFICATION_URLS", "")),
	}
}

// resolvePolicyPath applies the policy-file location fallback: an explicit
// POLICY_PATH always wins (even if missing), then the default location, then
// fallbackPath. A missing file is never auto-created - startup stays fail-closed.
func resolvePolicyPath(cfg config, fallbackPath string, lg *slog.Logger) config {
	if strings.TrimSpace(os.Getenv("POLICY_PATH")) != "" {
		return cfg
	}

	defaultExists := fileExists(cfg.policyPath)
	fallbackExists := fileExists(fallbackPath)

	switch {
	case defaultExists && fallbackExists:
		lg.Warn("policy.path_ambiguous",
			"chosen", cfg.policyPath,
			"ignored", fallbackPath,
			"hint", "both conventional locations exist; set POLICY_PATH to choose explicitly")
	case fallbackExists:
		lg.Info("policy.path_fallback",
			"path", fallbackPath,
			"reason", cfg.policyPath+" not found; using the directory-mount convention")

		cfg.policyPath = fallbackPath
	case !defaultExists:
		lg.Warn("policy.path_missing",
			"probed", cfg.policyPath+", "+fallbackPath,
			"hint", "mount a policy file or set POLICY_PATH; the file is not auto-created")
	}

	return cfg
}

// fileExists reports whether path exists and is a regular file.
func fileExists(path string) bool {
	st, err := os.Stat(path)

	return err == nil && st.Mode().IsRegular()
}

// setupLearning wires up the learner and starts its flush loop when learning mode is on.
func setupLearning(ctx context.Context, tracked *group, cfg config, lg *slog.Logger) config {
	if !cfg.learningMode {
		return cfg
	}

	seedLearningPolicy(cfg.policyPath, lg)

	cfg.learner = newLearner(cfg.policyPath, lg)

	tracked.run(lg, "learner", func() { cfg.learner.run(ctx) })

	lg.Info("learning_mode.enabled",
		"note", "no traffic will be blocked; observed domains/IPs are appended to the policy file",
		"path", cfg.policyPath,
	)

	return cfg
}

// seedLearningPolicy creates an empty allowlist when the policy file is missing.
// Enforcing modes stay fail-closed on a missing policy, but learning mode has
// nothing to enforce and this is what lets it run against an empty writable volume.
func seedLearningPolicy(path string, lg *slog.Logger) {
	if fileExists(path) {
		return
	}

	err := os.WriteFile(path, []byte("allowlist:\n  ips: []\n  domains: []\n"), 0o600)
	if err != nil {
		lg.Warn("learning.seed_failed",
			"path", path,
			"err", err,
			"hint", "learning mode needs a writable policy file; mount an emptyDir at its directory")

		return
	}

	lg.Info("learning.seeded", "path", path)
}

// effectiveDefaultAllow resolves the policy stance: the policy file's default_action
// wins over the DEFAULT_ACTION env var, which defaults to deny.
func effectiveDefaultAllow(cfg config, pol *policy.Policy) bool {
	action := cfg.defaultAction
	if pol != nil && pol.DefaultAction != "" {
		action = pol.DefaultAction
	}

	return action == policy.DefaultActionAllow
}

// startHealth publishes the applied policy first, so a passing startup probe means filtering is up.
func startHealth(
	ctx context.Context,
	tracked *group,
	cfg config,
	pol *policy.Policy,
	initialHash string,
	lg *slog.Logger,
) (config, error) {
	cfg, err := withRuntime(cfg, pol)
	if err != nil {
		return cfg, err
	}

	cfg.health = &runtimeHealth{}
	cfg.health.applyOK(cfg, initialHash)

	err = startHealthServer(ctx, tracked, cfg, lg)
	if err != nil {
		return cfg, err
	}

	return cfg, nil
}

func supervise(
	ctx context.Context,
	cancel context.CancelFunc,
	sigCh <-chan os.Signal,
	reloadCh <-chan policyUpdate,
	cfg config,
	lg *slog.Logger,
	svc **services,
) {
	logGrantChanges(lg, cfg.mode, nil, (*svc).grants, time.Now())

	for {
		select {
		case sig := <-sigCh:
			lg.Info("shutdown.signal", "signal", sig.String())
			cancel()
			(*svc).stop(lg)

			return

		case upd := <-reloadCh:
			if ctx.Err() != nil {
				(*svc).stop(lg)

				return
			}

			before := (*svc).grants
			cfg = applyReload(ctx, cfg, upd, lg, svc)
			logGrantChanges(lg, cfg.mode, before, (*svc).grants, time.Now())

		case <-grantCheck((*svc).grants, time.Now()):
			expireGrants(lg, cfg.mode, *svc, time.Now())

		case <-ctx.Done():
			(*svc).stop(lg)

			return
		}
	}
}

// applyReload returns the configuration now in force, which is the previous one on failure.
func applyReload(
	ctx context.Context,
	cfg config,
	upd policyUpdate,
	lg *slog.Logger,
	svc **services,
) config {
	lg.Info(
		"policy.reload_started",
		"hash", upd.hash,
		"domain_count", len(upd.pol.AllowDomains),
		"ip_count", len(upd.pol.AllowIPs),
		"deny_domain_count", len(upd.pol.DenyDomains),
		"deny_ip_count", len(upd.pol.DenyIPs),
	)

	inPlace := false

	next, err := checkedConfig(cfg, upd.pol, lg)
	if err == nil {
		now := time.Now()

		inPlace = appliesInPlace(cfg, next, *svc, upd.pol, now)
		if inPlace {
			(*svc).applyPolicy(upd.pol, now)
			next.health.applyOK(next, upd.hash)
			cfg = next
		} else {
			cfg, err = swapServices(ctx, cfg, next, upd, lg, svc)
		}
	}

	if err != nil {
		reportReloadError(ctx, cfg, lg, err)
	} else {
		cfg.metrics.RecordReload("success")
		cfg.health.applyGrantsOnceListening(upd.pol.GrantsHash, (*svc).listening, (*svc).stopped)
		lg.Info("policy.applied", "mode", cfg.mode, "hash", upd.hash,
			"filter_count", len(upd.pol.AllowDomains), "in_place", inPlace)
	}

	if upd.done != nil {
		upd.done <- err == nil
	}

	return cfg
}

// checkedConfig rejects an unenforceable policy before the running listeners are touched.
func checkedConfig(cfg config, pol *policy.Policy, lg *slog.Logger) (config, error) {
	next, err := withRuntime(cfg, pol)
	if err != nil {
		return cfg, err
	}

	err = validatePorts(next, lg)
	if err != nil {
		return cfg, err
	}

	err = checkDomainConstraints(pol, next, effectiveDefaultAllow(next, pol))
	if err != nil {
		return cfg, err
	}

	return next, nil
}

// swapServices keeps the old ruleset installed across the transition; the apply is atomic.
func swapServices(
	ctx context.Context,
	cfg, next config,
	upd policyUpdate,
	lg *slog.Logger,
	svc **services,
) (config, error) {
	old := *svc
	old.stop(lg)

	err := applyLoadedPolicy(ctx, next, upd.pol, lg)
	if err != nil {
		*svc = startServiceGroup(ctx, cfg, old.pol, lg)

		return cfg, err
	}

	*svc = startServiceGroup(ctx, next, upd.pol, lg)
	next.health.applyOK(next, upd.hash)

	return next, nil
}

type services struct {
	cancel    context.CancelFunc
	tracked   *group
	pol       *policy.Policy
	rules     *filter.Rules
	grants    []policy.Grant  // the grants of pol in force
	listening <-chan struct{} // closed once the proxies are listening
	stopped   <-chan struct{}
}

func startServiceGroup(ctx context.Context, cfg config, pol *policy.Policy, lg *slog.Logger) *services {
	svcCtx, cancel := context.WithCancel(ctx)
	tracked := &group{}
	grants, _ := activeGrants(pol.Grants, time.Now())
	rules := filter.NewRules(pol.AllowDomainRules, grants)

	listening := make(chan struct{})

	var once sync.Once

	startServices(svcCtx, tracked, cfg, pol, rules, lg, func() { once.Do(func() { close(listening) }) })

	return &services{
		cancel: cancel, tracked: tracked, pol: pol, rules: rules, grants: grants,
		listening: listening, stopped: svcCtx.Done(),
	}
}

// applyPolicy gives the running proxies pol's domain rules and the grants in force
// at now, without restarting them.
func (s *services) applyPolicy(pol *policy.Policy, now time.Time) {
	grants, _ := activeGrants(pol.Grants, now)
	s.rules.Set(pol.AllowDomainRules, grants)
	s.pol, s.grants = pol, grants
}

func (s *services) stop(lg *slog.Logger) {
	if s == nil {
		return
	}

	s.cancel()

	if !s.tracked.wait(serviceStopTimeout) {
		lg.Warn("services.stop_timeout", "timeout", serviceStopTimeout.String())
	}
}

func restartServices(
	ctx context.Context,
	cfg config,
	pol *policy.Policy,
	lg *slog.Logger,
	svc **services,
) {
	(*svc).stop(lg)
	*svc = startServiceGroup(ctx, cfg, pol, lg)
}

func shutdownGracefully(lg *slog.Logger, tracked *group, svc *services) {
	const shutdownGracePeriod = 3 * time.Second

	lg.Info("shutdown.graceful", "grace_period", shutdownGracePeriod.String())

	svc.stop(lg)

	if tracked.wait(shutdownGracePeriod) {
		lg.Info("shutdown.complete")
	} else {
		lg.Warn("shutdown.incomplete", "grace_period", shutdownGracePeriod.String())
	}

	logging.Shutdown(1 * time.Second)
}

func loadInitialPolicy(ctx context.Context, cfg config, lg *slog.Logger) (*policy.Policy, string, error) {
	pol, err := loadAndApplyPolicy(ctx, cfg, lg)
	if err != nil {
		return nil, "", err
	}

	return pol, pol.Hash, nil
}

func getGoVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		return info.GoVersion
	}

	return "unknown"
}

func printVersion(version, date, commit string) {
	short := commit
	if len(short) >= 7 {
		short = commit[:7]
	}

	_, _ = fmt.Fprintf(os.Stdout, "%s v%s %s (%s)\n", name, version, short, date)
	_, _ = fmt.Fprintf(os.Stdout, "Copyright (C) %s %s\n", licenseYear, licenseOwner)
	_, _ = fmt.Fprintf(os.Stdout, "Licensed under the %s license\n", licenseType)
}

func logStartupInfo(lg *slog.Logger, cfg config, version, date, commit string) {
	shortCommit := commit
	if len(shortCommit) > 7 {
		shortCommit = commit[:7]
	}

	kernel := "unavailable"

	var uname unix.Utsname
	if unix.Uname(&uname) == nil {
		kernel = unix.ByteSliceToString(uname.Release[:])
	}

	kv := []any{
		"name", name,
		"version", version,
		"commit", shortCommit,
		"go_version", getGoVersion(),
		"kernel", kernel,
		"build_date", date,
		"mode", cfg.mode,
		"default_action", cfg.defaultAction,
		"learning_mode", cfg.learningMode,
		"enforce", enforceLabel(cfg.auditMode),
		"policy_path", cfg.policyPath,
		"log_level", cfg.logLevel,
	}

	if cfg.hostname != "" {
		kv = append(kv, "hostname", cfg.hostname)
	}

	if cfg.logFile != "" {
		kv = append(kv, "log_file", cfg.logFile)
	}

	if isDNSMode(cfg.mode) {
		kv = append(kv, "dns_blocked_ttl", cfg.dnsBlockedTTL)
	}

	lg.Info("startup.info", kv...)

	if cfg.mode == actions.ModeHTTPS {
		lg.Debug("startup.ports", "http_port", cfg.httpPort, "https_port", cfg.httpsPort)
	}

	if isDNSMode(cfg.mode) {
		lg.Debug("startup.ports", "dns_port", cfg.dnsPort)
	}
}

// exportConfig resolves OTLP decision export. An unusable configuration leaves
// export off rather than half-configuring it.
func exportConfig(cfg config, version string) (otlp.Config, error) {
	hostname := cfg.hostname
	if hostname == "" {
		hostname, _ = os.Hostname()
	}

	export, err := otlp.ConfigFromEnv(os.Getenv, version, hostname)
	if err != nil {
		return otlp.Config{}, fmt.Errorf("decision export: %w", err)
	}

	return export, nil
}

// Only the endpoint is logged: the headers carry credentials.
func logExportInfo(lg *slog.Logger, export otlp.Config, err error) {
	switch {
	case err != nil:
		lg.Error("otlp.disabled", "err", err)
	case export.Endpoint == "":
		lg.Info("otlp.disabled")
	default:
		lg.Info("otlp.enabled", "endpoint", export.RedactedEndpoint())

		if strings.HasPrefix(export.Endpoint, "http://") && len(export.Headers) > 0 {
			lg.Warn("otlp.headers_unencrypted", "hint", "use an https endpoint to protect the headers")
		}
	}
}

// The URLs carry tokens, so only the service count is logged.
func logNotificationInfo(lg *slog.Logger, cfg config) {
	if cfg.notificationURLs == "" {
		lg.Info("notifications.disabled")

		return
	}

	lg.Info("notifications.enabled", "services", len(strings.Fields(cfg.notificationURLs)))
}

func normalizeMode(cfg config, lg *slog.Logger) config {
	switch cfg.defaultAction {
	case policy.DefaultActionDeny, policy.DefaultActionAllow:
	default:
		lg.Warn("default_action.invalid", "default_action", cfg.defaultAction, "defaulting_to", policy.DefaultActionDeny)
		cfg.defaultAction = policy.DefaultActionDeny
	}

	switch cfg.mode {
	case actions.ModeHTTPS, actions.ModeDNS, actions.ModeDNSStrict:
		return cfg
	case "":
		cfg.mode = actions.ModeHTTPS

		return cfg
	default:
		lg.Warn("filter_mode.invalid", "mode", cfg.mode, "defaulting_to", actions.ModeHTTPS)
		cfg.mode = actions.ModeHTTPS

		return cfg
	}
}

// maxBlockedTTL keeps a sinkhole answer from being cached longer than a day.
const maxBlockedTTL = 86400

func normalizeBlockedTTL(cfg config, lg *slog.Logger) config {
	if cfg.dnsBlockedTTL < 1 || cfg.dnsBlockedTTL > maxBlockedTTL {
		lg.Warn("dns_blocked_ttl.invalid",
			"value", os.Getenv("DNS_BLOCKED_TTL"), "range", "1-86400", "defaulting_to", filter.DefaultBlockedTTL)
		cfg.dnsBlockedTTL = filter.DefaultBlockedTTL
	}

	return cfg
}

// isDNSMode reports whether the mode runs the DNS proxy (plain or strict).
func isDNSMode(mode string) bool {
	return mode == actions.ModeDNS || mode == actions.ModeDNSStrict
}

func enforceLabel(audit bool) string {
	if audit {
		return "audit"
	}

	return "block"
}

func validatePorts(cfg config, lg *slog.Logger) error {
	if cfg.mode == actions.ModeHTTPS && cfg.httpPort == cfg.httpsPort {
		return fmt.Errorf("%w: HTTP_PORT and HTTPS_PORT cannot be the same (%s)", errPortConflict, cfg.httpPort)
	}

	if isDNSMode(cfg.mode) {
		if cfg.dnsPort == cfg.httpPort {
			lg.Warn(
				"config.port_overlap",
				"DNS_PORT", cfg.dnsPort,
				"HTTP_PORT", cfg.httpPort,
				"note", "DNS mode active, HTTP port not used",
			)
		}

		if cfg.dnsPort == cfg.httpsPort {
			lg.Warn(
				"config.port_overlap",
				"DNS_PORT", cfg.dnsPort,
				"HTTPS_PORT", cfg.httpsPort,
				"note", "DNS mode active, HTTPS port not used",
			)
		}
	}

	return nil
}

// checkDomainConstraints rejects constrained domain entries where they cannot be
// enforced, rather than accepting a policy quietly wider than it reads.
func checkDomainConstraints(pol *policy.Policy, cfg config, defaultAllow bool) error {
	constrained := make([]string, 0)

	for _, rule := range pol.AllowDomainRules {
		if rule.Constrained() {
			constrained = append(constrained, rule.Pattern)
		}
	}

	for _, grant := range pol.Grants {
		if grant.Rule.Constrained() {
			constrained = append(constrained, grant.Entry)
		}
	}

	if len(constrained) == 0 {
		return nil
	}

	if cfg.mode != actions.ModeDNSStrict {
		return fmt.Errorf("%w: %v require dns-strict mode (got %s)",
			errUnsupportedDomainConstraint, constrained, cfg.mode)
	}

	if defaultAllow || cfg.learningMode {
		return fmt.Errorf("%w: %v cannot be enforced under default_action=allow or learning mode",
			errUnsupportedDomainConstraint, constrained)
	}

	return nil
}

func loadAndApplyPolicy(ctx context.Context, cfg config, lg *slog.Logger) (*policy.Policy, error) {
	pol, err := readPolicy(cfg, lg)
	if err != nil {
		lg.Error("policy.read_error", "path", cfg.policyPath, "err", err)

		return nil, fmt.Errorf("failed to read policy: %w", err)
	}

	cfg, err = withRuntime(cfg, pol)
	if err != nil {
		return nil, err
	}

	err = validatePorts(cfg, lg)
	if err != nil {
		return nil, err
	}

	err = applyLoadedPolicy(ctx, cfg, pol, lg)
	if err != nil {
		return nil, err
	}

	return pol, nil
}

func applyLoadedPolicy(ctx context.Context, cfg config, pol *policy.Policy, lg *slog.Logger) error {
	defaultAllow := effectiveDefaultAllow(cfg, pol)

	lg.Info("policy.loaded",
		"default_allow", defaultAllow,
		"domain_count", len(pol.AllowDomains),
		"ip_count", len(pol.AllowIPs),
		"deny_domain_count", len(pol.DenyDomains),
		"deny_ip_count", len(pol.DenyIPs),
	)
	lg.Debug("policy.loaded.details",
		"domains", pol.AllowDomains, "ips", pol.AllowIPs,
		"deny_domains", pol.DenyDomains, "deny_ips", pol.DenyIPs,
	)

	if !defaultAllow && !cfg.learningMode && (len(pol.DenyIPs) > 0 || len(pol.DenyDomains) > 0) {
		lg.Warn("policy.denylist_ignored",
			"reason", "default_action is deny; denylist only applies with default_action: allow")
	}

	err := checkDomainConstraints(pol, cfg, defaultAllow)
	if err != nil {
		lg.Error("policy.unsupported_domain_port_constraint", "mode", cfg.mode, "err", err)

		return err
	}

	rules := nftables.PolicyRules{
		Mode:         cfg.mode,
		AllowIPs:     withClusterResolvers(cfg, pol.AllowIPs, defaultAllow, filter.ClusterResolverIPs(), lg),
		DenyIPs:      pol.DenyIPs,
		DefaultAllow: defaultAllow,
		Audit:        cfg.auditMode,
	}

	// Learning mode must never block: force a permissive ruleset with no IP denies.
	if cfg.learningMode {
		rules.DefaultAllow = true
		rules.DenyIPs = nil
	}

	err = nftables.ApplyPolicyRulesWithContext(ctx, rules, cfg.httpsPort, cfg.httpPort, cfg.dnsPort)
	if err != nil {
		lg.Error("nftables.apply_failed", "err", err)

		return fmt.Errorf("apply nftables rules: %w", err)
	}

	lg.Info("nftables.applied")

	return nil
}

// withClusterResolvers allows the pod's own resolver on port 53; only https mode lacks a DNS proxy.
// A permissive ruleset needs no rule and refuses port-constrained entries, so learning adds none.
func withClusterResolvers(
	cfg config,
	allowIPs []string,
	defaultAllow bool,
	resolvers []string,
	lg *slog.Logger,
) []string {
	if cfg.mode != actions.ModeHTTPS || defaultAllow || cfg.learningMode || !cfg.allowClusterResolver ||
		len(resolvers) == 0 {
		return allowIPs
	}

	out := append([]string(nil), allowIPs...)

	for _, addr := range resolvers {
		host := addr
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}

		out = append(out, "udp/"+host+":53", "tcp/"+host+":53")
	}

	lg.Info("policy.cluster_resolver_allowed", "resolvers", resolvers)

	return out
}

type retryPolicy struct {
	initial time.Duration
	max     time.Duration
	level   slog.Level
}

//nolint:gochecknoglobals // fixed policies, not configuration
var (
	filterRetry = retryPolicy{initial: filterRetryDelay, max: retryDelay, level: slog.LevelError}

	nflogRetry = retryPolicy{initial: retryDelay, max: 5 * time.Minute, level: slog.LevelWarn}
)

const retryResetAfter = 60 * time.Second

func (p retryPolicy) next(current time.Duration) time.Duration {
	if current <= 0 {
		return p.initial
	}

	next := current * 2
	if next > p.max {
		return p.max
	}

	return next
}

func runServiceWithRetry(
	ctx context.Context,
	tracked *group,
	serviceName string,
	lg *slog.Logger,
	retry retryPolicy,
	serviceFunc func() error,
) {
	tracked.run(lg, serviceName, func() {
		delay := retry.initial

		for {
			if ctx.Err() != nil {
				lg.Info(serviceName+".shutdown", "reason", "context canceled")

				return
			}

			started := time.Now()
			err := recovery.Recovered(serviceFunc)

			if ctx.Err() != nil {
				lg.Info(serviceName+".shutdown", "reason", "context canceled")

				return
			}

			if time.Since(started) >= retryResetAfter {
				delay = retry.initial
			}

			logServiceExit(ctx, lg, serviceName, retry.level, err, delay)

			if !sleepCtx(ctx, delay) {
				lg.Info(serviceName+".shutdown", "reason", "context canceled")

				return
			}

			delay = retry.next(delay)
		}
	})
}

func logServiceExit(
	ctx context.Context,
	lg *slog.Logger,
	serviceName string,
	level slog.Level,
	err error,
	delay time.Duration,
) {
	if err == nil {
		lg.Warn(serviceName+".exited_unexpectedly", "action", "retrying", "retry_in", delay.String())

		return
	}

	lg.Log(ctx, level, serviceName+".stopped", "err", err, "action", "retrying", "retry_in", delay.String())
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// startServices calls listening once the DNS proxy listens, and at once in other
// modes: grants files, which wait on it, apply only in dns-strict.
func startServices(
	ctx context.Context, tracked *group, cfg config, pol *policy.Policy, rules *filter.Rules, lg *slog.Logger,
	listening func(),
) {
	opts := filter.Options{
		DNSUpstreams: cfg.dnsUpstreams,
		DialTimeout:  defaultDialTimeout,
		IdleTimeout:  cfg.connMaxLifetime,
		MaxConns:     cfg.maxConns,
		DropWithRST:  true,
		Logger:       lg,
		DefaultAllow: effectiveDefaultAllow(cfg, pol),
		Denylist:     pol.DenyDomains,
		DenyIPs:      pol.DenyIPs,
		AllowIPs:     pol.AllowIPs,
		LearningMode: cfg.learningMode,
		OnLearn:      learnFunc(cfg.learner),
		AuditMode:    cfg.auditMode,
		DNSHardening: cfg.dnsHardening,
		DNSRateQPS:   cfg.dnsRateQPS,
		DNSRateBurst: cfg.dnsRateBurst,
		BlockedTTL:   cfg.dnsBlockedTTL,
		Mode:         cfg.mode,
	}

	if cfg.mode == actions.ModeDNSStrict {
		opts.OnResolved = strictResolvedHook(ctx, opts, lg)
	}

	if isDNSMode(cfg.mode) {
		opts.OnListening = listening
		startDNSService(ctx, tracked, cfg.dnsPort, rules, opts, lg)

		return
	}

	listening()
	startHTTPSServices(ctx, tracked, cfg, rules, opts, lg)
}

// strictResolvedHook returns the dns-strict callback that pushes resolved IPs into
// the kernel timeout set. Under default-allow or learning mode the ruleset is
// permissive, so strict enforcement degrades to plain DNS mode with a warning.
func strictResolvedHook(
	ctx context.Context,
	opts filter.Options,
	lg *slog.Logger,
) func(ips []string, ttl uint32, rules []policy.DomainRule, until time.Time) {
	if opts.DefaultAllow || opts.LearningMode {
		lg.Warn("dns_strict.degraded",
			"reason", "default_action=allow or learning mode active; connection-time enforcement disabled",
			"behaves_as", actions.ModeDNS,
		)

		return nil
	}

	return func(ips []string, ttl uint32, rules []policy.DomainRule, until time.Time) {
		err := nftables.AddResolvedIPs(ctx, ips, time.Duration(ttl)*time.Second, rules, until)
		if err != nil {
			lg.Warn("dns_strict.set_update_failed", "ips", ips, "err", err)
		}
	}
}

func startDNSService(
	ctx context.Context,
	tracked *group,
	dnsPort string,
	rules *filter.Rules,
	opts filter.Options,
	lg *slog.Logger,
) {
	lg.Debug("dns.starting", "addr", ":"+dnsPort)

	dnsOpts := opts
	dnsOpts.ListenAddr = ":" + dnsPort

	runServiceWithRetry(ctx, tracked, "dns", lg, filterRetry, func() error {
		return filter.Serve53(ctx, rules, dnsOpts)
	})
}

func startHTTPSServices(
	ctx context.Context,
	tracked *group,
	cfg config,
	rules *filter.Rules,
	opts filter.Options,
	lg *slog.Logger,
) {
	lg.Debug("https.starting", "addr", ":"+cfg.httpsPort)

	httpsOpts := opts
	httpsOpts.ListenAddr = ":" + cfg.httpsPort

	runServiceWithRetry(ctx, tracked, "https", lg, filterRetry, func() error {
		return filter.Serve443(ctx, rules, httpsOpts)
	})

	lg.Debug("http.starting", "addr", ":"+cfg.httpPort)

	httpOpts := opts
	httpOpts.ListenAddr = ":" + cfg.httpPort

	runServiceWithRetry(ctx, tracked, "http", lg, filterRetry, func() error {
		return filter.Serve80(ctx, rules, httpOpts)
	})
}

func startNflogStream(ctx context.Context, tracked *group, lg *slog.Logger) {
	lg.Info("nflog.listen")

	runServiceWithRetry(ctx, tracked, "nflog", lg, nflogRetry, func() error {
		return nftables.StreamNfLogWithLogger(ctx, lg)
	})
}

// shouldWatchPolicy reports whether the policy file drives the running ruleset,
// and why it does not when it is false.
func shouldWatchPolicy(cfg config) (bool, string) {
	// The learner keeps appending to the file, so reloading it only churns services.
	if cfg.learningMode {
		return false, "learning mode forces a permissive ruleset, so policy reloads have no effect"
	}

	// The file is not the active source, so its hash would report permanent drift.
	if policy.EnvOverride() {
		return false, "an environment policy overrides the policy file, so its content is not enforced"
	}

	return true, ""
}

func startPolicyWatcher(
	ctx context.Context,
	tracked *group,
	cfg config,
	lg *slog.Logger,
	initial *policy.Policy,
	reloadCh chan policyUpdate,
	hupCh <-chan os.Signal,
) {
	watch, reason := shouldWatchPolicy(cfg)
	if !watch {
		lg.Info("policy.watcher_disabled", "reason", reason)

		// SIGHUP stays registered, so it needs draining or an operator's reload
		// request is swallowed without explanation.
		tracked.run(lg, "policy_watcher", func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-hupCh:
					lg.Warn("policy.reload_ignored", "signal", "SIGHUP", "reason", reason)
				}
			}
		})

		return
	}

	lg.Info("policy.watcher_started", "path", cfg.policyPath, "interval", policyPollInterval.String())

	tracked.run(lg, "policy_watcher", func() {
		pollPolicyChanges(ctx, cfg, lg, initial, policyPollInterval, reloadCh, hupCh)
	})
}

// pollPolicyChanges starts from what was applied, not what is on disk now, so a
// change made while the agent was starting is still picked up.
func pollPolicyChanges(
	ctx context.Context,
	cfg config,
	lg *slog.Logger,
	initial *policy.Policy,
	interval time.Duration,
	reloadCh chan policyUpdate,
	hupCh <-chan os.Signal,
) {
	seen := watched{policy: initial.Hash, grants: initial.GrantsRead}

	t := time.NewTicker(interval)
	defer t.Stop()

	var grantsTick <-chan time.Time

	if cfg.grantsPath != "" {
		gt := time.NewTicker(grantsPollInterval)
		defer gt.Stop()

		grantsTick = gt.C
	}

	for {
		select {
		case <-ctx.Done():
			return

		case <-t.C:
			recovery.Call(lg, "policy_watcher", func() {
				seen = checkPolicyTick(ctx, cfg, lg, seen, reloadCh)
			})

		case <-grantsTick:
			recovery.Call(lg, "policy_watcher", func() {
				seen = checkGrantsTick(ctx, cfg, lg, seen, reloadCh)
			})

		// SIGHUP reloads now rather than waiting out the poll. In Kubernetes the
		// wait is kubelet's ConfigMap sync, not this ticker, so it does not help
		// there; it is for an operator who has just edited a mounted file.
		case <-hupCh:
			lg.Info("policy.reload_requested", "signal", "SIGHUP")

			recovery.Call(lg, "policy_watcher", func() {
				seen = forceReload(ctx, cfg, lg, seen, reloadCh)
			})
		}
	}
}

// checkPolicyTick runs one poll iteration: hashes the policy file, warns on a
// stale bind-mount inode, and triggers a reload when the content has changed.
func checkPolicyTick(
	ctx context.Context,
	cfg config,
	lg *slog.Logger,
	seen watched,
	reloadCh chan policyUpdate,
) watched {
	newHash, err := fileSHA256Hex(cfg.policyPath)
	if err != nil {
		lg.Warn("policy.hash_read_failed", "path", cfg.policyPath, "err", err)
		cfg.metrics.RecordReload("failure")
		cfg.health.readFailed(time.Now())

		return seen
	}

	// Atomic-save editors leave a single-file bind-mount on an unlinked inode, so the
	// path still resolves with old content and no reload fires. Mount the parent.
	unlinkErr := isInodeUnlinked(cfg.policyPath)
	if unlinkErr == nil {
		lg.Warn("policy.stale_inode",
			"path", cfg.policyPath,
			"hint", "inode is unlinked (nlink=0); live reload is broken. "+
				"Mount a directory instead of a single file: './policy/:/app/policy/' (see README)")
	}

	cfg.health.observe(newHash, time.Now())

	if newHash == seen.policy {
		return seen
	}

	lg.Info("policy.change_detected", "old_hash", seen.policy, "new_hash", newHash)

	return applyPolicyChange(ctx, cfg, lg, seen, reloadCh)
}

// forceReload applies the policy on disk whatever its hash, for SIGHUP.
func forceReload(
	ctx context.Context,
	cfg config,
	lg *slog.Logger,
	seen watched,
	reloadCh chan policyUpdate,
) watched {
	return applyPolicyChange(ctx, cfg, lg, seen, reloadCh)
}

// applyPolicyChange loads and applies the policy, keeping the previous one when the
// new one is rejected: replacing a working policy with nothing would open egress.
func applyPolicyChange(
	ctx context.Context,
	cfg config,
	lg *slog.Logger,
	seen watched,
	reloadCh chan policyUpdate,
) watched {
	pol, applied := reloadPolicy(ctx, cfg, lg, reloadCh)
	if !applied {
		return seen
	}

	return watched{policy: pol.Hash, grants: pol.GrantsRead}
}

// reloadPolicy returns the policy read, nil if none could be, and whether it was
// applied. Its hashes are of exactly the bytes parsed, even across a file swap.
func reloadPolicy(
	ctx context.Context, cfg config, lg *slog.Logger, reloadCh chan policyUpdate,
) (*policy.Policy, bool) {
	pol, err := readPolicy(cfg, lg)
	if err != nil {
		reportReloadError(ctx, cfg, lg, err)

		return nil, false
	}

	done := make(chan bool, 1)

	select {
	case reloadCh <- policyUpdate{hash: pol.Hash, pol: pol, done: done}:
	case <-ctx.Done():
		return pol, false
	}

	select {
	case applied := <-done:
		return pol, applied
	case <-ctx.Done():
		return pol, false
	}
}

func reportReloadError(ctx context.Context, cfg config, lg *slog.Logger, err error) {
	lg.Error("policy.reload_failed", "err", err)
	cfg.metrics.RecordReload("failure")
	cfg.health.applyFailed()

	if cfg.policyErrors != nil {
		cfg.policyErrors.RecordPolicyError(ctx, err)
	}
}

// isInodeUnlinked returns nil when path's inode has nlink zero, meaning an atomic-save
// editor unlinked it while a single-file bind-mount still holds the old inode.
func isInodeUnlinked(path string) error {
	cleanPath := filepath.Clean(strings.TrimSpace(path))

	var st unix.Stat_t

	err := unix.Lstat(cleanPath, &st)
	if err != nil {
		return fmt.Errorf("lstat %q: %w", cleanPath, err)
	}

	if st.Nlink != 0 {
		return errInodeLinked
	}

	return nil
}

func fileSHA256Hex(path string) (string, error) {
	cleanPath := filepath.Clean(strings.TrimSpace(path))
	if cleanPath == "" {
		return "", errPolicyPathEmpty
	}

	f, err := os.Open(cleanPath)
	if err != nil {
		return "", fmt.Errorf("open %q: %w", cleanPath, err)
	}

	h := sha256.New()

	_, copyErr := io.Copy(h, f)
	closeErr := f.Close()

	if copyErr != nil {
		if closeErr != nil {
			return "", fmt.Errorf("read %q: %w (close error: %w)", cleanPath, copyErr, closeErr)
		}

		return "", fmt.Errorf("read %q: %w", cleanPath, copyErr)
	}

	if closeErr != nil {
		return "", fmt.Errorf("close %q: %w", cleanPath, closeErr)
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

func getenvDefault(key, def string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}

	return v
}

// parseUint32Default reads s as a uint32, or def when it is not one, negative or too large.
func parseUint32Default(s string, def uint32) uint32 {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
	if err != nil {
		return def
	}

	return uint32(n)
}

func parseIntDefault(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}

	return n
}
