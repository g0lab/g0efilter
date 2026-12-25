package approver

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

const (
	maxTokenSize     = 16 << 10
	keyFetchTimeout  = 15 * time.Second
	bearerScheme     = "bearer "
	authHeader       = "Authorization"
	discoveryBackoff = 10 * time.Second
	// keyRefetchInterval bounds how often any one issuer URL is fetched.
	keyRefetchInterval = 10 * time.Second
)

var (
	errUnauthorized      = errors.New("not authorized for this workload")
	errDiscovery         = errors.New("issuer discovery failed")
	errKeyFetchThrottled = errors.New("issuer fetch throttled")
	errNotCached         = errors.New("no verifier yet")
)

// signingAlgs are the asymmetric algorithms accepted from workload issuers.
//
//nolint:gochecknoglobals // fixed list
var signingAlgs = []string{
	oidc.RS256, oidc.RS384, oidc.RS512, oidc.ES256, oidc.ES384, oidc.ES512, oidc.PS256, oidc.EdDSA,
}

// workloadAuth checks that a relay's bearer token is the identity configured for
// the workload it acts for.
type workloadAuth struct {
	cfg *Config

	mu        sync.Mutex
	verifiers map[string]*oidc.IDTokenVerifier
	failed    map[string]time.Time
	// building serializes discovery per issuer, outside mu, so one unreachable
	// issuer never holds up workloads of another.
	building map[string]*sync.Mutex
}

func newWorkloadAuth(cfg *Config, selfKey ed25519.PublicKey) *workloadAuth {
	a := &workloadAuth{
		cfg: cfg, verifiers: map[string]*oidc.IDTokenVerifier{}, failed: map[string]time.Time{},
		building: map[string]*sync.Mutex{},
	}

	if selfKey != nil {
		keySet := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{selfKey}}
		a.verifiers[SelfIssuer] = oidc.NewVerifier(cfg.PublicURL, keySet, &oidc.Config{
			ClientID: cfg.PublicURL, SupportedSigningAlgs: []string{oidc.EdDSA},
		})
	}

	return a
}

// authenticate returns nil only when r carries a valid token for workload.
func (a *workloadAuth) authenticate(ctx context.Context, r *http.Request, workload string) error {
	raw, ok := bearerToken(r)
	if !ok {
		return errUnauthorized
	}

	w, ok := a.cfg.workload(workload)
	if !ok {
		return errUnauthorized
	}

	verifier, err := a.verifier(ctx, w.Issuer)
	if err != nil {
		return err
	}

	token, err := verifier.Verify(ctx, raw)
	if err != nil {
		return fmt.Errorf("%w: %w", errUnauthorized, err)
	}

	if token.Subject != w.Subject {
		return errUnauthorized
	}

	return matchClaims(token, w.Claims)
}

func bearerToken(r *http.Request) (string, bool) {
	raw := r.Header.Get(authHeader)
	if len(raw) <= len(bearerScheme) || len(raw) > maxTokenSize ||
		!strings.EqualFold(raw[:len(bearerScheme)], bearerScheme) {
		return "", false
	}

	return strings.TrimSpace(raw[len(bearerScheme):]), true
}

// matchClaims requires each configured claim to be a string equal to its value.
func matchClaims(token *oidc.IDToken, want map[string]string) error {
	if len(want) == 0 {
		return nil
	}

	var claims map[string]any

	err := token.Claims(&claims)
	if err != nil {
		return fmt.Errorf("%w: %w", errUnauthorized, err)
	}

	for name, value := range want {
		if got, isString := claims[name].(string); !isString || got != value {
			return errUnauthorized
		}
	}

	return nil
}

// verifier builds an issuer's verifier on first use, so a service starts while an
// issuer is unreachable; a failed discovery is retried after discoveryBackoff.
func (a *workloadAuth) verifier(ctx context.Context, name string) (*oidc.IDTokenVerifier, error) {
	v, err := a.cached(name)
	if !errors.Is(err, errNotCached) {
		return v, err
	}

	a.mu.Lock()

	lock, ok := a.building[name]
	if !ok {
		lock = &sync.Mutex{}
		a.building[name] = lock
	}

	a.mu.Unlock()

	lock.Lock()
	defer lock.Unlock()

	// Another request may have finished while this one waited.
	v, err = a.cached(name)
	if !errors.Is(err, errNotCached) {
		return v, err
	}

	v, err = a.build(ctx, name)

	a.mu.Lock()
	defer a.mu.Unlock()

	if err != nil {
		a.failed[name] = time.Now()

		return nil, err
	}

	a.verifiers[name] = v
	delete(a.failed, name)

	return v, nil
}

// cached returns the issuer's verifier, its recent discovery failure, or
// errNotCached when neither is known.
func (a *workloadAuth) cached(name string) (*oidc.IDTokenVerifier, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if v, ok := a.verifiers[name]; ok {
		return v, nil
	}

	if last, ok := a.failed[name]; ok && time.Since(last) < discoveryBackoff {
		return nil, fmt.Errorf("%w for %s; retrying shortly", errDiscovery, name)
	}

	return nil, errNotCached
}

func (a *workloadAuth) build(ctx context.Context, name string) (*oidc.IDTokenVerifier, error) {
	var issuer IssuerConfig

	for _, is := range a.cfg.Issuers {
		if is.Name == name {
			issuer = is
		}
	}

	client, err := issuerClient(issuer)
	if err != nil {
		return nil, err
	}

	verifyConfig := &oidc.Config{ClientID: issuer.Audience, SupportedSigningAlgs: signingAlgs}

	// The key set keeps this context for later fetches, so it must outlive the request.
	keyCtx := oidc.ClientContext(context.WithoutCancel(ctx), client)

	if issuer.JWKSURL != "" {
		return oidc.NewVerifier(issuer.Issuer, oidc.NewRemoteKeySet(keyCtx, issuer.JWKSURL), verifyConfig), nil
	}

	// Nor may a caller that leaves fail the discovery for everyone waiting on it.
	discoverCtx, cancel := context.WithTimeout(keyCtx, keyFetchTimeout)
	defer cancel()

	provider, err := oidc.NewProvider(discoverCtx, issuer.Issuer)
	if err != nil {
		return nil, fmt.Errorf("%w for %s: %w", errDiscovery, name, err)
	}

	var claims struct {
		JWKSURI string `json:"jwks_uri"` //nolint:tagliatelle // OIDC discovery field
	}

	err = provider.Claims(&claims)
	if err != nil {
		return nil, fmt.Errorf("%w for %s: %w", errDiscovery, name, err)
	}

	return oidc.NewVerifier(issuer.Issuer, oidc.NewRemoteKeySet(keyCtx, claims.JWKSURI), verifyConfig), nil
}

// issuerClient trusts the issuer's CA file, if any, and sends its bearer token,
// re-read on each request because platforms rotate it.
func issuerClient(issuer IssuerConfig) (*http.Client, error) {
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errDiscovery
	}

	transport = transport.Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}

	if issuer.CAFile != "" {
		pem, err := os.ReadFile(issuer.CAFile)
		if err != nil {
			return nil, fmt.Errorf("issuer %s caFile: %w", issuer.Name, err)
		}

		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("issuer %s caFile: %w: no certificates", issuer.Name, errDiscovery)
		}

		transport.TLSClientConfig.RootCAs = pool
	}

	throttled := &throttledTransport{base: transport, last: map[string]time.Time{}}
	client := &http.Client{Timeout: keyFetchTimeout, Transport: throttled}

	if issuer.BearerTokenFile != "" {
		client.Transport = bearerTransport{base: throttled, tokenFile: issuer.BearerTokenFile, origins: issuerOrigins(issuer)}
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}

	return client, nil
}

// SECURITY: go-oidc fetches an issuer's keys again whenever a token fails to
// verify against the cached ones, and anyone can send such a token. Each URL is
// fetched at most once per keyRefetchInterval, so they cannot make the service
// flood the issuer; tokens signed with cached keys still verify meanwhile.
type throttledTransport struct {
	base http.RoundTripper

	mu   sync.Mutex
	last map[string]time.Time
}

func (t *throttledTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	key := r.URL.Scheme + "://" + r.URL.Host + r.URL.Path

	t.mu.Lock()

	if since := time.Since(t.last[key]); since < keyRefetchInterval {
		t.mu.Unlock()

		return nil, fmt.Errorf("%w: %s fetched %s ago", errKeyFetchThrottled, key, since.Round(time.Second))
	}

	t.last[key] = time.Now()
	t.mu.Unlock()

	resp, err := t.base.RoundTrip(r)
	if err != nil {
		return nil, fmt.Errorf("issuer request: %w", err)
	}

	return resp, nil
}

// issuerOrigins are where the issuer's bearer token may go: the origins of the
// configured issuer and JWKS URLs, never one a discovery document names.
func issuerOrigins(issuer IssuerConfig) []string {
	var origins []string

	for _, raw := range []string{issuer.Issuer, issuer.JWKSURL} {
		u, err := url.Parse(raw)
		if err == nil && u.Scheme == "https" && u.Host != "" {
			origins = append(origins, u.Host)
		}
	}

	return origins
}

type bearerTransport struct {
	base      http.RoundTripper
	tokenFile string
	origins   []string
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme == "https" && slices.Contains(b.origins, r.URL.Host) {
		token, err := os.ReadFile(b.tokenFile)
		if err != nil {
			return nil, fmt.Errorf("read issuer bearer token: %w", err)
		}

		r = r.Clone(r.Context())
		r.Header.Set(authHeader, "Bearer "+strings.TrimSpace(string(token)))
	}

	resp, err := b.base.RoundTrip(r)
	if err != nil {
		return nil, fmt.Errorf("issuer request: %w", err)
	}

	return resp, nil
}
