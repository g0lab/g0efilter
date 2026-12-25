package approver

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	sessionCookie = "__Host-g0efilter-grants-session"
	loginCookie   = "__Host-g0efilter-grants-login"
	sessionLife   = 8 * time.Hour
	loginLife     = 10 * time.Minute
	// maxSessions bounds signed-in browsers.
	maxSessions = 10000
)

var (
	errSignIn     = errors.New("sign-in failed")
	errNoIdentity = errors.New("the identity provider returned no usable identity")
)

// identity is a signed-in approver.
type identity struct {
	Subject string
	Email   string
	Groups  []string
}

// String names the approver in records and grant sets.
func (id identity) String() string {
	if id.Email != "" {
		return "email:" + id.Email
	}

	return "sub:" + id.Subject
}

// allowed reports whether any approver entry names this identity.
func (id identity) allowed(entries []string) bool {
	for _, e := range entries {
		kind, value, _ := strings.Cut(e, ":")

		switch {
		case kind == "email" && id.Email != "" && strings.EqualFold(value, id.Email):
			return true
		case kind == "sub" && value == id.Subject:
			return true
		case kind == "group" && slices.Contains(id.Groups, value):
			return true
		}
	}

	return false
}

type session struct {
	identity

	csrf    string
	expires time.Time
}

// login is a sign-in in progress, kept sealed in the browser's own cookie so
// anyone can start one without taking server memory from anyone else.
type login struct {
	State    string    `json:"state"`
	Verifier string    `json:"verifier"`
	Nonce    string    `json:"nonce"`
	Next     string    `json:"next"`
	Expires  time.Time `json:"expires"`
}

// webAuth signs approvers in with OpenID Connect and keeps their sessions.
type webAuth struct {
	cfg       *OIDCConfig
	publicURL string
	secret    string
	client    *http.Client
	// sealer encrypts and authenticates login cookies with a key that lives only
	// in this process, so a restart abandons sign-ins in progress.
	sealer cipher.AEAD

	mu       sync.Mutex
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
	sessions map[string]*session
}

func newWebAuth(cfg *OIDCConfig, publicURL string) (*webAuth, error) {
	key := make([]byte, 32)
	_, _ = rand.Read(key) // crypto/rand.Read never fails on supported platforms

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("login cookie key: %w", err)
	}

	sealer, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("login cookie key: %w", err)
	}

	a := &webAuth{
		cfg: cfg, publicURL: publicURL, sealer: sealer,
		client:   &http.Client{Timeout: keyFetchTimeout},
		sessions: map[string]*session{},
	}

	if cfg.ClientSecretFile != "" {
		secret, err := os.ReadFile(cfg.ClientSecretFile)
		if err != nil {
			return nil, fmt.Errorf("oidc clientSecretFile: %w", err)
		}

		a.secret = strings.TrimSpace(string(secret))
	}

	return a, nil
}

// ensure discovers the provider on first use, so the service starts while the
// provider is unreachable.
func (a *webAuth) ensure(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.oauth != nil {
		return nil
	}

	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, a.client), keyFetchTimeout)
	defer cancel()

	provider, err := oidc.NewProvider(ctx, a.cfg.Issuer)
	if err != nil {
		return fmt.Errorf("%w: discover %s: %w", errSignIn, a.cfg.Issuer, err)
	}

	scopes := append([]string{oidc.ScopeOpenID, "email", "profile"}, a.cfg.Scopes...)

	a.oauth = &oauth2.Config{
		ClientID: a.cfg.ClientID, ClientSecret: a.secret, Endpoint: provider.Endpoint(),
		RedirectURL: a.publicURL + "/callback", Scopes: slices.Compact(scopes),
	}
	a.verifier = provider.Verifier(&oidc.Config{ClientID: a.cfg.ClientID})

	return nil
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never fails on supported platforms

	return base64.RawURLEncoding.EncodeToString(b)
}

// SECURITY: keeps a post-sign-in redirect on this site. Browsers drop tabs and
// newlines from a URL and read a backslash as a slash, so "/\t/evil.example" would
// leave the site; only the characters this service's own paths use are let through.
func localPath(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsFunc(next, notPathChar) {
		return "/"
	}

	return next
}

func notPathChar(c rune) bool {
	return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune("/-_.?=&", c)
}

func (a *webAuth) start(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	err := a.ensure(ctx)
	if err != nil {
		return err
	}

	pending := login{
		State: randomToken(), Verifier: oauth2.GenerateVerifier(), Nonce: randomToken(),
		Next: localPath(r.URL.Query().Get("next")), Expires: time.Now().Add(loginLife),
	}

	sealed, err := a.seal(pending)
	if err != nil {
		return err
	}

	authURL := a.oauth.AuthCodeURL(pending.State, oidc.Nonce(pending.Nonce), oauth2.S256ChallengeOption(pending.Verifier))

	// Lax, not Strict: the provider's redirect back is a cross-site navigation.
	http.SetCookie(w, &http.Cookie{
		Name: loginCookie, Value: sealed, Path: "/", MaxAge: int(loginLife.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, authURL, http.StatusFound)

	return nil
}

// finish completes a sign-in: the state must match the cookie that started it,
// the code is exchanged with its PKCE verifier and the ID token's nonce checked.
func (a *webAuth) finish(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	state := r.URL.Query().Get("state")

	cookie, err := r.Cookie(loginCookie)
	if err != nil {
		return fmt.Errorf("%w: no sign-in in progress in this browser", errSignIn)
	}

	http.SetCookie(w, expiredCookie(loginCookie))

	pending, err := a.open(cookie.Value)
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(pending.State), []byte(state)) != 1 {
		return fmt.Errorf("%w: state does not match this browser's sign-in", errSignIn)
	}

	if time.Now().After(pending.Expires) {
		return fmt.Errorf("%w: sign-in expired; start again", errSignIn)
	}

	if msg := r.URL.Query().Get("error"); msg != "" {
		return fmt.Errorf("%w: provider returned %q", errSignIn, cleanText(msg))
	}

	id, err := a.exchange(ctx, r.URL.Query().Get("code"), pending)
	if err != nil {
		return err
	}

	a.newSession(w, id)
	http.Redirect(w, r, pending.Next, http.StatusFound)

	return nil
}

func (a *webAuth) seal(l login) (string, error) {
	data, err := json.Marshal(l)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errSignIn, err)
	}

	nonce := make([]byte, a.sealer.NonceSize())
	_, _ = rand.Read(nonce) // crypto/rand.Read never fails on supported platforms

	return base64.RawURLEncoding.EncodeToString(a.sealer.Seal(nonce, nonce, data, []byte(loginCookie))), nil
}

func (a *webAuth) open(value string) (login, error) {
	var l login

	data, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(data) < a.sealer.NonceSize() {
		return l, errSignIn
	}

	plain, err := a.sealer.Open(nil, data[:a.sealer.NonceSize()], data[a.sealer.NonceSize():], []byte(loginCookie))
	if err != nil {
		return l, errSignIn
	}

	err = json.Unmarshal(plain, &l)
	if err != nil {
		return l, errSignIn
	}

	return l, nil
}

func (a *webAuth) exchange(ctx context.Context, code string, pending login) (identity, error) {
	// The exchange carries the client secret and the code, so it follows no redirect.
	client := *a.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx = oidc.ClientContext(ctx, &client)

	token, err := a.oauth.Exchange(ctx, code, oauth2.VerifierOption(pending.Verifier))
	if err != nil {
		return identity{}, fmt.Errorf("%w: code exchange: %w", errSignIn, err)
	}

	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return identity{}, fmt.Errorf("%w: no ID token", errSignIn)
	}

	idToken, err := a.verifier.Verify(ctx, raw)
	if err != nil {
		return identity{}, fmt.Errorf("%w: %w", errSignIn, err)
	}

	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(pending.Nonce)) != 1 {
		return identity{}, fmt.Errorf("%w: nonce mismatch", errSignIn)
	}

	return a.identityOf(idToken)
}

func (a *webAuth) identityOf(idToken *oidc.IDToken) (identity, error) {
	var claims map[string]any

	err := idToken.Claims(&claims)
	if err != nil {
		return identity{}, fmt.Errorf("%w: %w", errSignIn, err)
	}

	id := identity{Subject: idToken.Subject}

	// SECURITY: an address proves nothing unless the provider says it verified it;
	// a missing or malformed email_verified claim is not a yes.
	if email, isString := claims["email"].(string); isString && claims["email_verified"] == true {
		id.Email = strings.ToLower(email)
	}

	if a.cfg.GroupsClaim != "" {
		if groups, isList := claims[a.cfg.GroupsClaim].([]any); isList {
			for _, g := range groups {
				if s, isString := g.(string); isString {
					id.Groups = append(id.Groups, s)
				}
			}
		}
	}

	if id.Subject == "" {
		return identity{}, errNoIdentity
	}

	return id, nil
}

func (a *webAuth) newSession(w http.ResponseWriter, id identity) {
	now := time.Now()
	key := randomToken()

	a.mu.Lock()

	for k, s := range a.sessions {
		if now.After(s.expires) {
			delete(a.sessions, k)
		}
	}

	// Past the cap the oldest sessions go; signing in again is cheap.
	for len(a.sessions) >= maxSessions {
		oldest := ""
		for k, s := range a.sessions {
			if oldest == "" || s.expires.Before(a.sessions[oldest].expires) {
				oldest = k
			}
		}

		delete(a.sessions, oldest)
	}

	a.sessions[key] = &session{identity: id, csrf: randomToken(), expires: now.Add(sessionLife)}

	a.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: key, Path: "/", MaxAge: int(sessionLife.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// sessionOf returns the request's live session, if any.
func (a *webAuth) sessionOf(r *http.Request) (*session, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, false
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	s, ok := a.sessions[cookie.Value]
	if !ok || time.Now().After(s.expires) {
		return nil, false
	}

	copied := *s

	return &copied, true
}

func (a *webAuth) end(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookie)
	if err == nil {
		a.mu.Lock()
		delete(a.sessions, cookie.Value)
		a.mu.Unlock()
	}

	http.SetCookie(w, expiredCookie(sessionCookie))
}

// expiredCookie deletes a cookie, with the attributes it was set with.
func expiredCookie(name string) *http.Cookie {
	return &http.Cookie{Name: name, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

// validCSRF compares a form's token with the session's in constant time.
func validCSRF(s *session, token string) bool {
	return token != "" && subtle.ConstantTimeCompare([]byte(s.csrf), []byte(token)) == 1
}
