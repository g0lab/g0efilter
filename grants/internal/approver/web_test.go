//nolint:testpackage // drives sessions and the sign-in flow directly
package approver

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/keys"
	"github.com/g0lab/g0efilter/grants/internal/wire"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const clientID = "g0efilter-grants"

func serveJSON(w http.ResponseWriter, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)

		return
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(data)
}

// fakeIDP is an OpenID provider that checks PKCE and signs RS256 ID tokens.
type fakeIDP struct {
	server *httptest.Server
	key    *rsa.PrivateKey

	mu     sync.Mutex
	codes  map[string]idpCode
	claims map[string]any
	nonce  string // overrides the nonce the client sent, when set
	moved  string // redirects the code exchange there, when set
}

type idpCode struct {
	challenge, nonce string
}

func newFakeIDP(t *testing.T) *fakeIDP {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	idp := &fakeIDP{key: key, codes: map[string]idpCode{}}
	mux := http.NewServeMux()

	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		base := idp.server.URL
		serveJSON(w, map[string]any{
			"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
			"jwks_uri": base + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		serveJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"},
		}})
	})
	mux.HandleFunc("POST /token", idp.token)

	idp.server = httptest.NewTLSServer(mux)
	t.Cleanup(idp.server.Close)

	return idp
}

// authorize stands in for the provider's sign-in page: it records the request
// and returns the code the browser would carry back.
func (idp *fakeIDP) authorize(t *testing.T, authURL string, claims map[string]any) (string, string) {
	t.Helper()

	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}

	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" {
		t.Fatalf("authorize request lacks PKCE or a nonce: %s", authURL)
	}

	code := "code-" + q.Get("state")[:8]

	idp.mu.Lock()
	idp.codes[code] = idpCode{challenge: q.Get("code_challenge"), nonce: q.Get("nonce")}
	idp.claims = claims
	idp.mu.Unlock()

	return q.Get("state"), code
}

func (idp *fakeIDP) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()

	idp.mu.Lock()
	c, ok := idp.codes[r.PostForm.Get("code")]
	delete(idp.codes, r.PostForm.Get("code"))
	claims, nonce, moved := idp.claims, idp.nonce, idp.moved
	idp.mu.Unlock()

	if moved != "" {
		http.Redirect(w, r, moved, http.StatusTemporaryRedirect)

		return
	}

	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))

		return
	}

	if nonce == "" {
		nonce = c.nonce
	}

	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: idp.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))

	now := time.Now()
	std := jwt.Claims{
		Issuer: idp.server.URL, Subject: "user-1", Audience: jwt.Audience{clientID},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Hour)),
	}

	idToken, _ := jwt.Signed(signer).Claims(std).Claims(map[string]any{"nonce": nonce}).Claims(claims).Serialize()

	w.Header().Set("Content-Type", "application/json")
	serveJSON(w, map[string]any{
		"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": idToken,
	})
}

func newWebService(t *testing.T, idp *fakeIDP) *Service {
	t.Helper()

	dir := t.TempDir()

	key, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}

	err = keys.WritePrivate(filepath.Join(dir, "signing.pem"), key)
	if err != nil {
		t.Fatal(err)
	}

	issuer := "https://idp.example.test"
	if idp != nil {
		issuer = idp.server.URL
	}

	cfg := &Config{
		PublicURL: "https://grants.example.test", SigningKeyFile: filepath.Join(dir, "signing.pem"),
		OIDC:     &OIDCConfig{Issuer: issuer, ClientID: clientID, GroupsClaim: "groups"},
		Defaults: defaultLimits(),
		Issuers:  []IssuerConfig{{Name: "k8s", Issuer: "https://k8s.example.test", Audience: "grants"}},
		Workloads: []WorkloadConfig{
			{Name: "agent-one", Issuer: "k8s", Subject: "sa:one", Approvers: []string{"email:alice@example.com"}},
			{Name: "agent-two", Issuer: "k8s", Subject: "sa:two", Approvers: []string{"group:platform"}},
		},
	}

	err = cfg.validate()
	if err != nil {
		t.Fatalf("validate: %v", err)
	}

	svc, err := New(cfg, discard())
	if err != nil {
		t.Fatal(err)
	}

	if idp != nil {
		svc.web.client = idp.server.Client()
	}

	return svc
}

type browser struct {
	t       *testing.T
	handler http.Handler
	cookies map[string]*http.Cookie
}

// reply is a handler's answer, read whole.
type reply struct {
	StatusCode int
	Header     http.Header
	Body       string
}

func (b *browser) do(method, path string, form url.Values, headers map[string]string) reply {
	b.t.Helper()

	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}

	req := httptest.NewRequestWithContext(b.t.Context(), method, "https://grants.example.test"+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	for k, v := range headers {
		req.Header.Set(k, v)
	}

	for _, c := range b.cookies {
		req.AddCookie(c)
	}

	rec := httptest.NewRecorder()
	b.handler.ServeHTTP(rec, req)

	resp := rec.Result()
	defer func() { _ = resp.Body.Close() }()

	for _, c := range resp.Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
	}

	return reply{StatusCode: resp.StatusCode, Header: resp.Header, Body: rec.Body.String()}
}

func newBrowser(t *testing.T, svc *Service) *browser {
	t.Helper()

	return &browser{t: t, handler: svc.Handler(), cookies: map[string]*http.Cookie{}}
}

// signedIn gives the browser a session for id, skipping the provider, and
// returns its CSRF token.
func signedIn(t *testing.T, svc *Service, b *browser, id identity) string {
	t.Helper()

	rec := httptest.NewRecorder()
	svc.web.newSession(rec, id)

	resp := rec.Result()
	_ = resp.Body.Close()

	cookie := resp.Cookies()[0]
	b.cookies[cookie.Name] = cookie

	svc.web.mu.Lock()
	defer svc.web.mu.Unlock()

	return svc.web.sessions[cookie.Value].csrf
}

func pendingRequest(t *testing.T, svc *Service, workload string) wire.RequestStatus {
	t.Helper()

	st, _, err := svc.submit(wire.Request{
		Workload: workload, Host: "api.example.com", Minutes: 5, Reason: "notes <b>bold</b>",
	})
	if err != nil {
		t.Fatal(err)
	}

	return st
}

// beginSignIn visits path signed out, follows the redirect to sign in, and returns
// the provider URL the browser is sent to.
func beginSignIn(t *testing.T, b *browser, path string) string {
	t.Helper()

	resp := b.do(http.MethodGet, path, nil, nil)
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "/login?next=") {
		t.Fatalf("unsigned visit = %d to %q, want a redirect to sign in", resp.StatusCode, resp.Header.Get("Location"))
	}

	resp = b.do(http.MethodGet, resp.Header.Get("Location"), nil, nil)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("/login = %d", resp.StatusCode)
	}

	login := b.cookies[loginCookie]
	if login == nil || !login.Secure || !login.HttpOnly || login.SameSite != http.SameSiteLaxMode {
		t.Fatalf("login cookie = %+v, want Secure, HttpOnly, SameSite=Lax", login)
	}

	return resp.Header.Get("Location")
}

func callback(b *browser, state, code string) reply {
	return b.do(http.MethodGet, "/callback?state="+url.QueryEscape(state)+"&code="+url.QueryEscape(code), nil, nil)
}

func TestSigningInRunsTheCodeFlowWithPKCEAndANonce(t *testing.T) {
	t.Parallel()

	idp := newFakeIDP(t)
	svc := newWebService(t, idp)
	b := newBrowser(t, svc)
	st := pendingRequest(t, svc, "agent-one")

	state, code := idp.authorize(t, beginSignIn(t, b, "/requests/"+st.ID),
		map[string]any{"email": "Alice@Example.com", "email_verified": true})

	resp := callback(b, state, code)
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/requests/"+st.ID {
		t.Fatalf("/callback = %d to %q, want a redirect back to the request: %s",
			resp.StatusCode, resp.Header.Get("Location"), resp.Body)
	}

	if session := b.cookies[sessionCookie]; session == nil || !session.Secure || !session.HttpOnly {
		t.Fatalf("session cookie = %+v", session)
	}

	resp = b.do(http.MethodGet, "/requests/"+st.ID, nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Body, "email:alice@example.com") {
		t.Errorf("request page = %d, want it for alice:\n%s", resp.StatusCode, resp.Body)
	}

	if strings.Contains(resp.Body, "<b>bold</b>") {
		t.Error("the workload's reason was rendered as HTML")
	}

	// The code and state are single use.
	if resp := callback(b, state, code); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a replayed callback = %d, want 403", resp.StatusCode)
	}
}

func TestASignInIsRefusedUnlessEveryCheckHolds(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T, idp *fakeIDP, b *browser, state, code string) reply{
		"a callback from another browser": func(_ *testing.T, _ *fakeIDP, b *browser, state, code string) reply {
			delete(b.cookies, loginCookie)

			return b.do(http.MethodGet, "/callback?state="+url.QueryEscape(state)+"&code="+code, nil, nil)
		},
		"a tampered sign-in cookie": func(_ *testing.T, _ *fakeIDP, b *browser, state, code string) reply {
			c := *b.cookies[loginCookie] //nolint:gosec // a copy of the service's own cookie, attributes kept
			mid := len(c.Value) / 2

			flipped := byte('A')
			if c.Value[mid] == 'A' {
				flipped = 'B'
			}

			c.Value = c.Value[:mid] + string(flipped) + c.Value[mid+1:]
			b.cookies[loginCookie] = &c

			return b.do(http.MethodGet, "/callback?state="+url.QueryEscape(state)+"&code="+code, nil, nil)
		},
		"a forged state": func(_ *testing.T, _ *fakeIDP, b *browser, _, code string) reply {
			return b.do(http.MethodGet, "/callback?state=forged&code="+code, nil, nil)
		},
		"an ID token with another nonce": func(_ *testing.T, idp *fakeIDP, b *browser, state, code string) reply {
			idp.mu.Lock()
			idp.nonce = "another"
			idp.mu.Unlock()

			return b.do(http.MethodGet, "/callback?state="+url.QueryEscape(state)+"&code="+code, nil, nil)
		},
		"a code the provider rejects": func(_ *testing.T, _ *fakeIDP, b *browser, state, _ string) reply {
			return b.do(http.MethodGet, "/callback?state="+url.QueryEscape(state)+"&code=unknown", nil, nil)
		},
		"a provider error": func(_ *testing.T, _ *fakeIDP, b *browser, state, _ string) reply {
			return b.do(http.MethodGet, "/callback?state="+url.QueryEscape(state)+"&error=access_denied", nil, nil)
		},
	}

	for name, attack := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			idp := newFakeIDP(t)
			svc := newWebService(t, idp)
			b := newBrowser(t, svc)

			resp := b.do(http.MethodGet, "/login", nil, nil)
			state, code := idp.authorize(t, resp.Header.Get("Location"), map[string]any{"email": "alice@example.com"})

			resp = attack(t, idp, b, state, code)
			if resp.StatusCode != http.StatusForbidden || b.cookies[sessionCookie] != nil {
				t.Errorf("callback = %d with session %v, want 403 and no session", resp.StatusCode, b.cookies[sessionCookie])
			}
		})
	}
}

// Anyone can start a sign-in, so starting many must not lock approvers out.
func TestManySignInsInProgressNeverLockOutAnApprover(t *testing.T) {
	t.Parallel()

	idp := newFakeIDP(t)
	svc := newWebService(t, idp)

	for range 2000 {
		resp := newBrowser(t, svc).do(http.MethodGet, "/login", nil, nil)
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("starting a sign-in = %d, want 302", resp.StatusCode)
		}
	}

	b := newBrowser(t, svc)
	resp := b.do(http.MethodGet, "/login", nil, nil)
	state, code := idp.authorize(t, resp.Header.Get("Location"),
		map[string]any{"email": "alice@example.com", "email_verified": true})

	resp = b.do(http.MethodGet, "/callback?state="+url.QueryEscape(state)+"&code="+code, nil, nil)
	if resp.StatusCode != http.StatusFound || b.cookies[sessionCookie] == nil {
		t.Errorf("signing in after a flood = %d with session %v, want 302 and a session",
			resp.StatusCode, b.cookies[sessionCookie])
	}
}

// Some providers, such as Entra ID, send an email claim they have not verified
// and no email_verified claim at all; only an explicit true counts.
func TestAnEmailNotPositivelyVerifiedDoesNotMakeAnApprover(t *testing.T) {
	t.Parallel()

	cases := map[string]map[string]any{
		"verified false":    {"email": "alice@example.com", "email_verified": false},
		"no verified claim": {"email": "alice@example.com"},
		"verified a string": {"email": "alice@example.com", "email_verified": "true"},
	}

	for name, claims := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			idp := newFakeIDP(t)
			svc := newWebService(t, idp)
			b := newBrowser(t, svc)
			st := pendingRequest(t, svc, "agent-one")

			resp := b.do(http.MethodGet, "/login", nil, nil)
			state, code := idp.authorize(t, resp.Header.Get("Location"), claims)
			b.do(http.MethodGet, "/callback?state="+url.QueryEscape(state)+"&code="+code, nil, nil)

			resp = b.do(http.MethodGet, "/requests/"+st.ID, nil, nil)
			if resp.StatusCode != http.StatusNotFound {
				t.Errorf("request page for an address not verified = %d, want 404", resp.StatusCode)
			}
		})
	}
}

func TestDecidingNeedsASessionAFormTokenAndASameSiteForm(t *testing.T) {
	t.Parallel()

	svc := newWebService(t, nil)
	st := pendingRequest(t, svc, "agent-one")
	form := url.Values{"action": {"approve"}, "minutes": {"5"}}
	path := "/requests/" + st.ID + "/decision"

	anonymous := newBrowser(t, svc)
	if resp := anonymous.do(http.MethodPost, path, form, nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a decision with no session = %d, want 403", resp.StatusCode)
	}

	b := newBrowser(t, svc)
	csrf := signedIn(t, svc, b, identity{Subject: "u1", Email: "alice@example.com"})

	if resp := b.do(http.MethodPost, path, form, nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a decision with no form token = %d, want 403", resp.StatusCode)
	}

	withToken := url.Values{"action": {"approve"}, "minutes": {"5"}, "csrf": {csrf}}

	resp := b.do(http.MethodPost, path, withToken, map[string]string{"Sec-Fetch-Site": "cross-site"})
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("a cross-site decision = %d, want 403", resp.StatusCode)
	}

	odd := url.Values{"action": {"approve"}, "minutes": {"7"}, "csrf": {csrf}}
	if resp := b.do(http.MethodPost, path, odd, nil); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("approving a length not offered = %d, want 400", resp.StatusCode)
	}

	resp = b.do(http.MethodPost, path, withToken, map[string]string{"Sec-Fetch-Site": "same-origin"})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("a valid decision = %d: %s", resp.StatusCode, resp.Body)
	}

	got, g, _ := svc.store.get(st.ID)
	if got.Status != wire.StatusApproved || got.DecidedBy != "email:alice@example.com" || g == nil {
		t.Errorf("request after approval = %+v", got)
	}
}

func TestOnlyAWorkloadsApproversSeeAndDecideItsRequests(t *testing.T) {
	t.Parallel()

	svc := newWebService(t, nil)
	one := pendingRequest(t, svc, "agent-one")
	two := pendingRequest(t, svc, "agent-two")

	b := newBrowser(t, svc)
	csrf := signedIn(t, svc, b, identity{Subject: "u2", Email: "bob@example.com", Groups: []string{"platform"}})

	page := b.do(http.MethodGet, "/", nil, nil).Body
	if strings.Contains(page, one.ID) || !strings.Contains(page, two.ID) {
		t.Errorf("bob's index lists agent-one's request or misses agent-two's:\n%s", page)
	}

	if resp := b.do(http.MethodGet, "/requests/"+one.ID, nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("another team's request page = %d, want 404", resp.StatusCode)
	}

	form := url.Values{"action": {"deny"}, "csrf": {csrf}}
	if resp := b.do(http.MethodPost, "/requests/"+one.ID+"/decision", form, nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("deciding another team's request = %d, want 404", resp.StatusCode)
	}

	if got, _, _ := svc.store.get(one.ID); got.Status != wire.StatusPending {
		t.Errorf("agent-one's request became %s", got.Status)
	}
}

func TestSigningOutEndsTheSession(t *testing.T) {
	t.Parallel()

	svc := newWebService(t, nil)
	b := newBrowser(t, svc)
	csrf := signedIn(t, svc, b, identity{Subject: "u1", Email: "alice@example.com"})
	old := b.cookies[sessionCookie]

	if resp := b.do(http.MethodPost, "/logout", url.Values{"csrf": {csrf}}, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("/logout = %d", resp.StatusCode)
	}

	b.cookies[sessionCookie] = old // a stolen copy of the old cookie

	if resp := b.do(http.MethodGet, "/", nil, nil); resp.StatusCode != http.StatusFound {
		t.Errorf("the old session still works: %d", resp.StatusCode)
	}
}

// A provider signs a returning approver straight back in, so signing out must not
// lead to the sign-in page by itself.
func TestSigningOutDoesNotSignTheApproverStraightBackIn(t *testing.T) {
	t.Parallel()

	svc := newWebService(t, nil)
	b := newBrowser(t, svc)
	csrf := signedIn(t, svc, b, identity{Subject: "u1", Email: "alice@example.com"})

	resp := b.do(http.MethodPost, "/logout", url.Values{"csrf": {csrf}}, nil)

	resp = b.do(http.MethodGet, resp.Header.Get("Location"), nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Body, "You have signed out") {
		t.Errorf("after signing out = %d to %q, want a page saying so", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// The code exchange carries the client secret and the authorization code.
func TestTheCodeExchangeFollowsNoRedirect(t *testing.T) {
	t.Parallel()

	var elsewhere atomic.Int32

	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	t.Cleanup(target.Close)

	idp := newFakeIDP(t)
	idp.moved = target.URL
	b := newBrowser(t, newWebService(t, idp))

	state, code := idp.authorize(t, beginSignIn(t, b, "/"), map[string]any{})

	if resp := callback(b, state, code); resp.StatusCode != http.StatusForbidden || elsewhere.Load() != 0 {
		t.Errorf("callback = %d with %d exchanges sent to the redirect target, want 403 and none",
			resp.StatusCode, elsewhere.Load())
	}
}

func TestADecisionMadeElsewhereIsShownInsteadOfABareError(t *testing.T) {
	t.Parallel()

	svc := newWebService(t, nil)
	st := pendingRequest(t, svc, "agent-one")
	b := newBrowser(t, svc)
	csrf := signedIn(t, svc, b, identity{Subject: "u1", Email: "alice@example.com"})

	_, err := svc.decide(st.ID, "local:uid=1000", false, 0, "use the mirror")
	if err != nil {
		t.Fatal(err)
	}

	form := url.Values{"action": {"approve"}, "minutes": {"5"}, "csrf": {csrf}}

	resp := b.do(http.MethodPost, "/requests/"+st.ID+"/decision", form, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("approving a denied request = %d, want 409", resp.StatusCode)
	}

	for _, want := range []string{"was not recorded", "Denied by local:uid=1000", "use the mirror", "api.example.com"} {
		if !strings.Contains(resp.Body, want) {
			t.Errorf("the answer lacks %q:\n%s", want, resp.Body)
		}
	}

	if strings.Contains(resp.Body, `value="approve"`) {
		t.Error("a decided request still offers to approve")
	}
}

func TestARevokedGrantNamesWhoRevokedItNotWhoApprovedIt(t *testing.T) {
	t.Parallel()

	svc := newWebService(t, nil)
	st := pendingRequest(t, svc, "agent-one")

	approved, err := svc.decide(st.ID, "email:bob@example.com", true, 5, "")
	if err != nil {
		t.Fatal(err)
	}

	_, err = svc.revoke(approved.GrantID, "local:uid=1000", "")
	if err != nil {
		t.Fatal(err)
	}

	b := newBrowser(t, svc)
	signedIn(t, svc, b, identity{Subject: "u1", Email: "alice@example.com"})

	for _, path := range []string{"/", "/requests/" + st.ID} {
		page := b.do(http.MethodGet, path, nil, nil).Body
		if !strings.Contains(page, "Revoked by local:uid=1000") {
			t.Errorf("%s does not name who revoked the grant:\n%s", path, page)
		}
	}
}

func TestADecisionNamingNoKnownActionIsRefused(t *testing.T) {
	t.Parallel()

	svc := newWebService(t, nil)
	st := pendingRequest(t, svc, "agent-one")
	b := newBrowser(t, svc)
	csrf := signedIn(t, svc, b, identity{Subject: "u1", Email: "alice@example.com"})

	for _, action := range []string{"", "Approve"} {
		form := url.Values{"action": {action}, "minutes": {"5"}, "csrf": {csrf}}

		resp := b.do(http.MethodPost, "/requests/"+st.ID+"/decision", form, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("action %q = %d, want 400", action, resp.StatusCode)
		}
	}

	if got, _, _ := svc.store.get(st.ID); got.Status != wire.StatusPending {
		t.Errorf("the request became %s without an answer", got.Status)
	}
}

func TestAnExpiredRequestOffersNoDecisionBeforeTheSweepRuns(t *testing.T) {
	t.Parallel()

	svc := newWebService(t, nil)
	st := pendingRequest(t, svc, "agent-one")
	b := newBrowser(t, svc)
	signedIn(t, svc, b, identity{Subject: "u1", Email: "alice@example.com"})

	svc.now = func() time.Time { return time.Now().Add(defaultRequestLifetime) }

	page := b.do(http.MethodGet, "/requests/"+st.ID, nil, nil).Body
	if strings.Contains(page, `value="approve"`) || !strings.Contains(page, "Expired") {
		t.Errorf("a request past its lifetime is not shown as expired:\n%s", page)
	}
}

func TestSomeoneWhoApprovesNothingIsToldSo(t *testing.T) {
	t.Parallel()

	svc := newWebService(t, nil)

	for email, want := range map[string]bool{"carol@example.com": true, "alice@example.com": false} {
		b := newBrowser(t, svc)
		signedIn(t, svc, b, identity{Subject: "u3", Email: email})

		page := b.do(http.MethodGet, "/", nil, nil).Body
		if got := strings.Contains(page, "not an approver"); got != want {
			t.Errorf("%s told they approve nothing = %v, want %v", email, got, want)
		}
	}
}

func TestAnEndedSessionLeadsBackToTheRequest(t *testing.T) {
	t.Parallel()

	svc := newWebService(t, nil)
	st := pendingRequest(t, svc, "agent-one")
	form := url.Values{"action": {"approve"}, "minutes": {"5"}}

	resp := newBrowser(t, svc).do(http.MethodPost, "/requests/"+st.ID+"/decision", form, nil)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(resp.Body, "/login?next=%2Frequests%2F"+st.ID) {
		t.Errorf("a decision after the session ended = %d, want a link back to the request:\n%s", resp.StatusCode, resp.Body)
	}
}
