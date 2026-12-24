// Package relay runs beside one workload: it forwards the workload's requests to
// the approval service and writes the workload's signed grant set into the grants
// file its g0efilter reads.
package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/g0lab/g0efilter/agent/policy"
	"github.com/g0lab/g0efilter/grants/internal/keys"
	"github.com/g0lab/g0efilter/grants/internal/target"
	"github.com/g0lab/g0efilter/grants/internal/wire"
	"go.yaml.in/yaml/v4"
)

const (
	defaultMaxMinutes = 60
	maxMaxMinutes     = 24 * 60
	syncWait          = 30 * time.Second
	minBackoff        = time.Second
	maxBackoff        = 30 * time.Second
	confirmTimeout    = 15 * time.Second
	confirmPoll       = 200 * time.Millisecond
	recheckEvery      = 10 * time.Second
	grantsHeader      = "# Written by g0efilter-grants relay; any edit is overwritten.\n"
)

var (
	errRelayConfig = errors.New("invalid relay config")
	errLapsed      = errors.New("already lapsed")
	errTooLong     = errors.New("lasts longer than the relay's cap")
)

// Config is the relay's configuration.
type Config struct {
	ApproverURL   string
	CAFile        string
	Workload      string
	TokenFile     string
	PublicKeyFile string
	GrantsPath    string
	// Listen is a loopback host:port or unix:/path for the workload's requests.
	Listen string
	// FilterHealth is g0efilter's HEALTH_SOCKET_PATH, which confirms a grants file applied.
	FilterHealth string
	MaxMinutes   int
}

// Relay is one running relay.
type Relay struct {
	cfg     Config
	issuer  string
	client  *http.Client
	trusted []ed25519.PublicKey
	log     *slog.Logger
	now     func() time.Time
	// applied reads the grants file hash g0efilter reports in force.
	applied func(ctx context.Context) (string, error)

	mu      sync.Mutex
	grants  []wire.Grant
	written string
	// until is the validUntil written with the grants; zero when none is.
	until   time.Time
	inForce bool
	synced  bool
	// fresh is when the last verified grant set expires.
	fresh   time.Time
	changed chan struct{}
}

// New validates cfg and loads the keys it names.
func New(cfg Config, lg *slog.Logger) (*Relay, error) {
	err := cfg.validate()
	if err != nil {
		return nil, err
	}

	trusted, err := keys.LoadPublic(cfg.PublicKeyFile)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errRelayConfig, err)
	}

	client, err := httpClient(cfg.CAFile)
	if err != nil {
		return nil, err
	}

	u, _ := url.Parse(cfg.ApproverURL)

	return &Relay{
		cfg: cfg, issuer: u.Scheme + "://" + u.Host, client: client, trusted: trusted, log: lg, now: time.Now,
		applied: func(ctx context.Context) (string, error) {
			return readFilterGrantsHash(ctx, cfg.FilterHealth)
		},
		changed: make(chan struct{}),
	}, nil
}

// Run syncs grants and serves the workload until ctx ends.
func (r *Relay) Run(ctx context.Context) error {
	ln, err := listen(ctx, r.cfg.Listen)
	if err != nil {
		return err
	}

	srv := newLocalServer(r)

	errs := make(chan error, 1)

	go func() { errs <- srv.Serve(ln) }()
	go r.syncLoop(ctx)
	go r.recheck(ctx)

	r.log.Info("relay.started", "workload", r.cfg.Workload, "approver", r.issuer, "listen", r.cfg.Listen,
		"grants_path", r.cfg.GrantsPath)

	select {
	case <-ctx.Done():
	case err = <-errs:
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	_ = srv.Shutdown(shutdownCtx)

	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}

	return err
}

func (c *Config) validate() error {
	err := validApproverURL(c.ApproverURL)
	if err != nil {
		return err
	}

	switch {
	case c.Workload == "":
		return fmt.Errorf("%w: workload is required", errRelayConfig)
	case c.TokenFile == "", c.PublicKeyFile == "", c.GrantsPath == "":
		return fmt.Errorf("%w: token file, public key file and grants path are required", errRelayConfig)
	case !filepath.IsAbs(c.FilterHealth):
		// SECURITY: g0efilter's abstract socket is open to the whole network
		// namespace, the workload included, so only a socket file is trusted.
		return fmt.Errorf("%w: filter health must be the path of g0efilter's HEALTH_SOCKET_PATH, got %q",
			errRelayConfig, c.FilterHealth)
	}

	if c.MaxMinutes == 0 {
		c.MaxMinutes = defaultMaxMinutes
	}

	if c.MaxMinutes < 1 || c.MaxMinutes > maxMaxMinutes {
		return fmt.Errorf("%w: max minutes %d must be 1 to %d", errRelayConfig, c.MaxMinutes, maxMaxMinutes)
	}

	return validListen(c.Listen)
}

func validApproverURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("%w: approver URL %q must be a scheme and host", errRelayConfig, raw)
	}

	loopback := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback) {
		return fmt.Errorf("%w: approver URL must be https (http only on a loopback address)", errRelayConfig)
	}

	return nil
}

func httpClient(caFile string) (*http.Client, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}

	if caFile != "" {
		pem, err := os.ReadFile(caFile) //nolint:gosec // an operator-chosen CA path
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}

		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}

		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%w: CA file holds no certificates", errRelayConfig)
		}

		tlsConfig.RootCAs = pool
	}

	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errRelayConfig
	}

	transport = transport.Clone()
	transport.TLSClientConfig = tlsConfig

	// Every call carries the workload's token, so none follows a redirect.
	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// watch returns a channel closed at the relay's next state change.
func (r *Relay) watch() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.changed
}

func (r *Relay) broadcast() {
	close(r.changed)
	r.changed = make(chan struct{})
}

// state returns the grants written, whether the filter has applied them and
// still enforces them, past no validUntil, and whether any set has been received.
func (r *Relay) state() ([]wire.Grant, bool, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	inForce := r.inForce && (r.until.IsZero() || r.until.After(r.now()))

	return slices.Clone(r.grants), inForce, r.synced
}

// apply writes the grants it can vouch for if they changed, and starts
// confirming that the filter has applied them.
func (r *Relay) apply(ctx context.Context, set wire.GrantSet) error {
	now := r.now()
	expiry := time.Unix(set.Expiry, 0)
	kept := r.vouched(set, now)

	err := r.write(ctx, kept, r.validUntil(kept, expiry, now), set.Version)
	if err != nil {
		return err
	}

	r.mu.Lock()
	r.synced, r.fresh = true, expiry
	r.broadcast()
	r.mu.Unlock()

	return nil
}

// SECURITY: validUntil makes g0efilter itself drop the grants once the set they
// came from expires, should this relay crash, restart or fail to write while the
// approval service is away. It reuses the one written while that has over half
// the set's life left, so a sync that changes nothing rewrites nothing.
func (r *Relay) validUntil(kept []wire.Grant, expiry, now time.Time) time.Time {
	if len(kept) == 0 {
		return time.Time{}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.until.IsZero() && r.until.Before(expiry) && r.until.Sub(now) > expiry.Sub(now)/2 {
		return r.until
	}

	return expiry
}

// SECURITY: a grant set the relay cannot refresh may hide a revocation, so once
// the last one verified has expired, or the validUntil written before it, its
// grants are withdrawn until the approval service answers again.
func (r *Relay) withdrawIfStale(ctx context.Context) {
	r.mu.Lock()

	deadline := r.fresh
	if !r.until.IsZero() && r.until.Before(deadline) {
		deadline = r.until
	}

	stale := r.synced && r.now().After(deadline)
	r.mu.Unlock()

	if !stale {
		return
	}

	r.log.Warn("relay.grants_withdrawn", "reason", "no grant set from the approval service since the last one expired")

	err := r.write(ctx, nil, time.Time{}, 0)
	if err != nil {
		r.log.Error("relay.withdraw_failed", "err", err)

		return
	}

	r.mu.Lock()
	r.synced = false
	r.broadcast()
	r.mu.Unlock()
}

// write puts grants in the grants file, if they or until changed, and confirms them.
func (r *Relay) write(ctx context.Context, kept []wire.Grant, until time.Time, version uint64) error {
	data, err := renderGrants(kept, until)
	if err != nil {
		return err
	}

	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])

	r.mu.Lock()
	unchanged := hash == r.written
	r.mu.Unlock()

	if !unchanged {
		err = writeAtomic(r.cfg.GrantsPath, data)
		if err != nil {
			return err
		}

		r.log.Info("relay.grants_written", "path", r.cfg.GrantsPath, "grants", len(kept), "version", version)
	}

	r.mu.Lock()
	r.grants, r.until = kept, until

	if !unchanged {
		r.written, r.inForce = hash, false
	}

	r.broadcast()
	r.mu.Unlock()

	// Confirmed again on each sync: a filter briefly unreachable is noticed once
	// it answers, and one that restarted and rejected the file is no longer trusted.
	go r.confirm(ctx, hash)

	return nil
}

// vouched keeps the set's grants this relay accepts, one per entry, the latest
// expiry winning, sorted by entry.
func (r *Relay) vouched(set wire.GrantSet, now time.Time) []wire.Grant {
	latest := map[string]wire.Grant{}

	for _, g := range set.Grants {
		entry, err := r.entryFor(g, now)
		if err != nil {
			r.log.Warn("relay.grant_refused", "grant", g.ID, "host", g.Host, "err", err)

			continue
		}

		g.Entry = entry
		if cur, ok := latest[entry]; !ok || g.Expires.After(cur.Expires) {
			latest[entry] = g
		}
	}

	kept := make([]wire.Grant, 0, len(latest))
	for _, g := range latest {
		kept = append(kept, g)
	}

	slices.SortFunc(kept, func(a, b wire.Grant) int { return strings.Compare(a.Entry, b.Entry) })

	return kept
}

// SECURITY: entryFor renders a grant for this relay's filter mode, refusing one
// the agent would refuse, one already lapsed, or one longer than the local cap:
// a defense should the approval service's signing key ever leak.
func (r *Relay) entryFor(g wire.Grant, now time.Time) (string, error) {
	tgt, err := target.Parse(g.Host, g.Port, g.Protocol)
	if err != nil {
		return "", fmt.Errorf("grant %s: %w", g.ID, err)
	}

	if !g.Expires.After(now) {
		return "", errLapsed
	}

	if g.Expires.After(now.Add(time.Duration(r.cfg.MaxMinutes) * time.Minute)) {
		return "", fmt.Errorf("%w of %d minutes", errTooLong, r.cfg.MaxMinutes)
	}

	return tgt.String(), nil
}

func renderGrants(grants []wire.Grant, until time.Time) ([]byte, error) {
	doc := policy.GrantsFile{Grants: make([]policy.GrantEntry, 0, len(grants))}

	for _, g := range grants {
		doc.Grants = append(doc.Grants, policy.GrantEntry{Entry: g.Entry, Expires: g.Expires.UTC().Format(time.RFC3339)})
	}

	if !until.IsZero() {
		doc.ValidUntil = until.UTC().Format(time.RFC3339)
	}

	body, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("render grants: %w", err)
	}

	return append([]byte(grantsHeader), body...), nil
}

// writeAtomic replaces path whole, so the agent never reads half a file. The
// directory must be mounted, not the file, for the rename to reach the agent.
func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".grants-*")
	if err != nil {
		return fmt.Errorf("write grants: %w", err)
	}

	defer func() { _ = os.Remove(tmp.Name()) }()

	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(0o644)
	}

	if err == nil {
		err = tmp.Sync()
	}

	err = errors.Join(err, tmp.Close())
	if err != nil {
		return fmt.Errorf("write grants: %w", err)
	}

	err = os.Rename(tmp.Name(), path)
	if err != nil {
		return fmt.Errorf("replace grants: %w", err)
	}

	return nil
}

// confirm marks the grants in force while a ready filter reports the hash
// written, and not in force while it reports another or cannot be read.
func (r *Relay) confirm(ctx context.Context, hash string) {
	deadline := time.Now().Add(confirmTimeout)

	for time.Now().Before(deadline) {
		applied, err := r.applied(ctx)
		r.setInForce(hash, err == nil && applied == hash)

		// A file since replaced is the next confirmation's to wait for.
		if err == nil && applied == hash || !r.wrote(hash) {
			return
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(confirmPoll):
		}
	}

	r.log.Warn("relay.grants_unconfirmed", "path", r.cfg.GrantsPath,
		"hint", "g0efilter has not applied the grants file; it must run dns-strict with a default-deny policy "+
			"and GRANTS_PATH set, and logs policy.grants_rejected otherwise")
}

// wrote reports whether the grants file still holds what hash names.
func (r *Relay) wrote(hash string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.written == hash
}

// setInForce reports whether it withdrew a confirmation.
func (r *Relay) setInForce(hash string, inForce bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.written != hash || r.inForce == inForce {
		return false
	}

	r.inForce = inForce
	r.broadcast()

	return !inForce
}

// recheck keeps the confirmation current between syncs, which stall while the
// approval service is away, so a filter that stops answering stops confirming.
func (r *Relay) recheck(ctx context.Context) {
	tick := time.NewTicker(recheckEvery)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			r.recheckOnce(ctx)
		}
	}
}

func (r *Relay) recheckOnce(ctx context.Context) {
	r.mu.Lock()
	hash := r.written
	r.mu.Unlock()

	if hash == "" {
		return
	}

	applied, err := r.applied(ctx)
	if r.setInForce(hash, err == nil && applied == hash) {
		r.log.Warn("relay.grants_unconfirmed", "path", r.cfg.GrantsPath, "applied", applied, "err", err)
	}
}

func (r *Relay) syncLoop(ctx context.Context) {
	backoff := minBackoff
	after := ""

	for ctx.Err() == nil {
		set, err := r.fetchGrantSet(ctx, after)
		if err == nil {
			err = r.apply(ctx, set)
		}

		if err != nil {
			r.log.Warn("relay.sync_failed", "err", err, "retry_in", backoff.String())
			r.withdrawIfStale(ctx)

			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}

			backoff = min(backoff*2, maxBackoff)
			// Its grants may be withdrawn by now, so the next set is wanted at once.
			after = ""

			continue
		}

		backoff = minBackoff
		after = strconv.FormatUint(set.Version, 10)
	}
}
