package approver_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/approver"
	"github.com/g0lab/g0efilter/grants/internal/keys"
	"github.com/g0lab/g0efilter/grants/internal/wire"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	publicURL = "https://grants.example.test"
	testNonce = "made-up-nonce-0123456789"
)

const baseConfig = `publicUrl: ` + publicURL + `
signingKeyFile: DIR/signing.pem
tokenPublicKeyFile: DIR/token.pem.pub
stateFile: DIR/state.json
adminSocket: DIR/admin.sock
defaults:
  maxMinutes: 15
  maxPending: 3
  maxPerHour: 5
never: [paste.example]
workloads:
  - name: agent-one
    issuer: self
    subject: agent-one
  - name: agent-two
    issuer: self
    subject: agent-two
    ports: [tcp/443, tcp/8443]
  - name: agent-claims
    issuer: self
    subject: agent-claims
    claims: {repository_owner: g0lab}
`

type fixture struct {
	t        *testing.T
	dir      string
	svc      *approver.Service
	api      *httptest.Server
	admin    *httptest.Server
	tokenKey ed25519.PrivateKey
	signPub  []ed25519.PublicKey
}

func writeFile(t *testing.T, path, contents string) {
	t.Helper()

	err := os.WriteFile(path, []byte(contents), 0o600)
	if err != nil {
		t.Fatal(err)
	}
}

func newKeyFiles(t *testing.T, path string) ed25519.PrivateKey {
	t.Helper()

	key, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}

	err = keys.WritePrivate(path, key)
	if err != nil {
		t.Fatal(err)
	}

	pub, _ := key.Public().(ed25519.PublicKey)

	err = keys.WritePublic(path+".pub", pub)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	dir := t.TempDir()
	f := &fixture{t: t, dir: dir}

	signKey := newKeyFiles(t, filepath.Join(dir, "signing.pem"))
	f.tokenKey = newKeyFiles(t, filepath.Join(dir, "token.pem"))

	pub, _ := signKey.Public().(ed25519.PublicKey)
	f.signPub = []ed25519.PublicKey{pub}

	writeFile(t, filepath.Join(dir, "approver.yaml"), strings.ReplaceAll(baseConfig, "DIR", dir))
	f.start()

	return f
}

func (f *fixture) start() {
	f.t.Helper()

	cfg, err := approver.LoadConfig(filepath.Join(f.dir, "approver.yaml"))
	if err != nil {
		f.t.Fatalf("LoadConfig: %v", err)
	}

	f.svc, err = approver.New(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		f.t.Fatalf("New: %v", err)
	}

	f.api = httptest.NewServer(f.svc.Handler())
	f.admin = httptest.NewServer(f.svc.AdminHandler())

	f.t.Cleanup(f.api.Close)
	f.t.Cleanup(f.admin.Close)
}

func (f *fixture) token(workload string) string {
	f.t.Helper()

	token, err := keys.IssueWorkloadToken(f.tokenKey, publicURL, workload, time.Hour, time.Now())
	if err != nil {
		f.t.Fatal(err)
	}

	return token
}

func do(t *testing.T, method, url, token string, body any) (int, []byte) {
	t.Helper()

	var reader io.Reader

	switch b := body.(type) {
	case nil:
	case string:
		reader = strings.NewReader(b)
	default:
		data, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}

		reader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(t.Context(), method, url, reader)
	if err != nil {
		t.Fatal(err)
	}

	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	data, _ := io.ReadAll(resp.Body)

	return resp.StatusCode, data
}

func (f *fixture) ask(workload string, req wire.Request) (int, wire.RequestStatus) {
	f.t.Helper()

	req.Workload = workload
	code, data := do(f.t, http.MethodPost, f.api.URL+"/v1/requests", f.token(workload), req)

	var st wire.RequestStatus

	_ = json.Unmarshal(data, &st)

	return code, st
}

func (f *fixture) adminPost(path string, body any) (int, wire.RequestStatus) {
	f.t.Helper()

	code, data := do(f.t, http.MethodPost, f.admin.URL+path, "", body)

	var st wire.RequestStatus

	_ = json.Unmarshal(data, &st)

	return code, st
}

func (f *fixture) grantSet(workload string) wire.GrantSet {
	f.t.Helper()

	code, data := do(f.t, http.MethodGet, f.api.URL+"/v1/workloads/"+workload+"/grantset?nonce="+testNonce,
		f.token(workload), nil)
	if code != http.StatusOK {
		f.t.Fatalf("grantset = %d %s", code, data)
	}

	set, err := keys.VerifyGrantSet(string(data), f.signPub, publicURL, workload, testNonce, time.Now())
	if err != nil {
		f.t.Fatalf("VerifyGrantSet: %v", err)
	}

	return set
}

func apiReq() wire.Request {
	return wire.Request{Host: "API.example.com", Reason: "fetch the release notes"}
}

func TestARelayRequestIsRecordedForApproval(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	code, st := f.ask("agent-one", apiReq())
	if code != http.StatusCreated {
		t.Fatalf("POST /v1/requests = %d, want 201", code)
	}

	if st.Status != wire.StatusPending || st.Host != "api.example.com" || st.Port != 443 ||
		st.Protocol != "tcp" || st.Minutes != 1 || st.Workload != "agent-one" {
		t.Errorf("status = %+v, want a pending tcp/api.example.com:443 for 1 minute", st)
	}
}

// Only the workload's own identity may ask, so one compromised workload cannot
// spend another's approvals or learn about them.
func TestARequestNeedsTheWorkloadsOwnToken(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	otherKey, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}

	forged, _ := keys.IssueWorkloadToken(otherKey, publicURL, "agent-one", time.Hour, time.Now())
	expired, _ := keys.IssueWorkloadToken(f.tokenKey, publicURL, "agent-one", time.Hour, time.Now().Add(-3*time.Hour))
	wrongIssuer, _ := keys.IssueWorkloadToken(f.tokenKey, "https://evil.example", "agent-one", time.Hour, time.Now())

	cases := map[string]struct{ workload, token string }{
		"no token":                 {"agent-one", ""},
		"not a JWT":                {"agent-one", "garbage"},
		"another workload's token": {"agent-one", f.token("agent-two")},
		"signed by another key":    {"agent-one", forged},
		"expired":                  {"agent-one", expired},
		"from another issuer":      {"agent-one", wrongIssuer},
		"an unknown workload":      {"agent-three", f.token("agent-three")},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := apiReq()
			req.Workload = tc.workload

			code, data := do(t, http.MethodPost, f.api.URL+"/v1/requests", tc.token, req)
			if code != http.StatusUnauthorized {
				t.Errorf("POST /v1/requests = %d %s, want 401", code, data)
			}
		})
	}
}

// signedToken signs claims with key as the service's own issuer would, so a test
// can vary one claim at a time.
func signedToken(t *testing.T, key ed25519.PrivateKey, claims map[string]any) string {
	t.Helper()

	pub, _ := key.Public().(ed25519.PublicKey)
	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), keys.KeyID(pub))

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}

	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}

	return token
}

func TestATokenMustBeForThisServiceAndCarryTheWorkloadsClaims(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	now := time.Now()
	claims := func(sub string, extra map[string]any) map[string]any {
		c := map[string]any{
			"iss": publicURL, "aud": publicURL, "sub": sub, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		}
		maps.Copy(c, extra)

		return c
	}
	wrongAudience := claims("agent-one", nil)
	wrongAudience["aud"] = "https://other.example"

	cases := map[string]struct {
		workload, token string
		want            int
	}{
		"for another audience": {"agent-one", signedToken(t, f.tokenKey, wrongAudience), http.StatusUnauthorized},
		"without a required claim": {
			"agent-claims", signedToken(t, f.tokenKey, claims("agent-claims", nil)), http.StatusUnauthorized,
		},
		"with another claim value": {"agent-claims", signedToken(t, f.tokenKey,
			claims("agent-claims", map[string]any{"repository_owner": "evil"})), http.StatusUnauthorized},
		"with a claim of another type": {"agent-claims", signedToken(t, f.tokenKey,
			claims("agent-claims", map[string]any{"repository_owner": []string{"g0lab"}})), http.StatusUnauthorized},
		"with every claim": {"agent-claims", signedToken(t, f.tokenKey,
			claims("agent-claims", map[string]any{"repository_owner": "g0lab"})), http.StatusCreated},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := apiReq()
			req.Workload = tc.workload

			code, data := do(t, http.MethodPost, f.api.URL+"/v1/requests", tc.token, req)
			if code != tc.want {
				t.Errorf("POST /v1/requests = %d %s, want %d", code, data, tc.want)
			}
		})
	}
}

func TestARequestOutsideTheWorkloadsLimitsIsRefused(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	cases := map[string]any{
		"a port it may not ask for":      wire.Request{Workload: "agent-one", Host: "api.example.com", Port: 22, Reason: "x"},
		"a never-granted host":           wire.Request{Workload: "agent-one", Host: "paste.example", Reason: "x"},
		"a never-granted subdomain":      wire.Request{Workload: "agent-one", Host: "a.paste.example", Reason: "x"},
		"a never-granted host and a dot": wire.Request{Workload: "agent-one", Host: "PASTE.example.", Reason: "x"},
		"a never-granted host and dots":  wire.Request{Workload: "agent-one", Host: "paste.example..", Reason: "x"},
		"a never-granted host, a space":  wire.Request{Workload: "agent-one", Host: "paste.example .", Reason: "x"},
		"a wildcard":                     wire.Request{Workload: "agent-one", Host: "*.example.com", Reason: "x"},
		"an IP address":                  wire.Request{Workload: "agent-one", Host: "192.0.2.1", Reason: "x"},
		"no reason":                      wire.Request{Workload: "agent-one", Host: "api.example.com"},
		"a reason of hidden text": wire.Request{
			Workload: "agent-one", Host: "api.example.com", Reason: "\u200b\u202e",
		},
		"an unknown field": `{"workload":"agent-one","host":"api.example.com","reason":"x","allow":"*"}`,
	}

	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			code, data := do(t, http.MethodPost, f.api.URL+"/v1/requests", f.token("agent-one"), body)
			if code != http.StatusBadRequest {
				t.Errorf("POST /v1/requests = %d %s, want 400", code, data)
			}
		})
	}

	// agent-two's own port list allows 8443.
	code, _ := f.ask("agent-two", wire.Request{Host: "api.example.com", Port: 8443, Reason: "x"})
	if code != http.StatusCreated {
		t.Errorf("a port in the workload's own list was refused: %d", code)
	}
}

func TestRequestedMinutesNeverExceedTheWorkloadsMaximum(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	_, st := f.ask("agent-one", wire.Request{Host: "api.example.com", Minutes: 999, Reason: "x"})
	if st.Minutes != 15 {
		t.Errorf("minutes = %d, want the 15-minute maximum", st.Minutes)
	}
}

func TestAskingAgainReturnsThePendingRequest(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	_, first := f.ask("agent-one", apiReq())

	code, second := f.ask("agent-one", apiReq())
	if code != http.StatusOK || second.ID != first.ID {
		t.Errorf("second ask = %d %s, want 200 and the first request %s", code, second.ID, first.ID)
	}
}

func TestPendingRequestsAreCapped(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	for _, host := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		if code, _ := f.ask("agent-one", wire.Request{Host: host, Reason: "x"}); code != http.StatusCreated {
			t.Fatalf("ask %s = %d", host, code)
		}
	}

	code, _ := f.ask("agent-one", wire.Request{Host: "d.example.com", Reason: "x"})
	if code != http.StatusTooManyRequests {
		t.Errorf("a fourth pending request = %d, want 429", code)
	}

	// The cap is per workload.
	if code, _ := f.ask("agent-two", wire.Request{Host: "d.example.com", Reason: "x"}); code != http.StatusCreated {
		t.Errorf("another workload was capped too: %d", code)
	}
}

func TestAnApprovedRequestIsInTheSignedGrantSet(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	_, st := f.ask("agent-one", apiReq())
	before := f.grantSet("agent-one")

	code, approved := f.adminPost("/v1/admin/requests/"+st.ID+"/approve", map[string]any{"minutes": 5})
	if code != http.StatusOK || approved.Status != wire.StatusApproved || approved.Expires == nil {
		t.Fatalf("approve = %d %+v", code, approved)
	}

	if left := time.Until(*approved.Expires); left < 4*time.Minute || left > 5*time.Minute {
		t.Errorf("the grant lapses in %s, want about 5 minutes", left)
	}

	requireOneGrant(t, f.grantSet("agent-one"), before.Version, st.ID)

	if other := f.grantSet("agent-two"); len(other.Grants) != 0 {
		t.Errorf("another workload's set carries the grant: %+v", other)
	}
}

// requireOneGrant checks a set is newer than version and holds request's grant alone.
func requireOneGrant(t *testing.T, set wire.GrantSet, version uint64, request string) {
	t.Helper()

	if set.Version <= version || len(set.Grants) != 1 {
		t.Fatalf("grant set = %+v, want one grant in a newer version", set)
	}

	g := set.Grants[0]
	if g.Host != "api.example.com" || g.Port != 443 || g.Request != request || !strings.HasPrefix(g.Approver, "local") {
		t.Errorf("grant = %+v", g)
	}
}

func TestADecidedRequestCannotBeDecidedAgain(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	_, st := f.ask("agent-one", apiReq())

	code, denied := f.adminPost("/v1/admin/requests/"+st.ID+"/deny", map[string]any{"message": "use the mirror"})
	if code != http.StatusOK || denied.Status != wire.StatusDenied || denied.Message != "use the mirror" {
		t.Fatalf("deny = %d %+v", code, denied)
	}

	if code, _ := f.adminPost("/v1/admin/requests/"+st.ID+"/approve", map[string]any{}); code != http.StatusConflict {
		t.Errorf("approving a denied request = %d, want 409", code)
	}
}

func TestApprovingForLongerThanTheMaximumIsRefused(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	_, st := f.ask("agent-one", apiReq())

	code, _ := f.adminPost("/v1/admin/requests/"+st.ID+"/approve", map[string]any{"minutes": 60})
	if code != http.StatusBadRequest {
		t.Errorf("approve for 60 minutes = %d, want 400", code)
	}
}

func TestARevokedGrantLeavesTheGrantSet(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	_, st := f.ask("agent-one", apiReq())
	_, approved := f.adminPost("/v1/admin/requests/"+st.ID+"/approve", map[string]any{})
	granted := f.grantSet("agent-one")

	code, revoked := f.adminPost("/v1/admin/grants/"+approved.GrantID+"/revoke", map[string]any{"message": "done"})
	if code != http.StatusOK || revoked.Status != wire.StatusRevoked {
		t.Fatalf("revoke = %d %+v", code, revoked)
	}

	set := f.grantSet("agent-one")
	if len(set.Grants) != 0 || set.Version <= granted.Version {
		t.Errorf("grant set after revoke = %+v, want none in a newer version", set)
	}

	code, _ = f.adminPost("/v1/admin/grants/"+approved.GrantID+"/revoke", map[string]any{})
	if code != http.StatusConflict {
		t.Errorf("revoking twice = %d, want 409", code)
	}
}

func TestAWorkloadCannotSeeAnotherWorkloadsRequest(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	_, st := f.ask("agent-one", apiReq())

	code, _ := do(t, http.MethodGet, f.api.URL+"/v1/requests/"+st.ID, f.token("agent-two"), nil)
	if code != http.StatusNotFound {
		t.Errorf("another workload's status = %d, want 404 as for an unknown ID", code)
	}

	code, _ = do(t, http.MethodGet, f.api.URL+"/v1/workloads/agent-one/grantset?nonce="+testNonce,
		f.token("agent-two"), nil)
	if code != http.StatusUnauthorized {
		t.Errorf("another workload's grant set = %d, want 401", code)
	}
}

func TestLongPollsReturnAsSoonAsADecisionLands(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	_, st := f.ask("agent-one", apiReq())

	type result struct {
		code int
		body []byte
	}

	statusDone := make(chan result, 1)
	setDone := make(chan result, 1)

	go func() {
		code, body := do(t, http.MethodGet, f.api.URL+"/v1/requests/"+st.ID+"?wait=30", f.token("agent-one"), nil)
		statusDone <- result{code, body}
	}()

	version := f.grantSet("agent-one").Version

	go func() {
		code, body := do(t, http.MethodGet,
			f.api.URL+"/v1/workloads/agent-one/grantset?after="+jsonNumber(version)+"&wait=30&nonce="+testNonce,
			f.token("agent-one"), nil)
		setDone <- result{code, body}
	}()

	start := time.Now()

	f.adminPost("/v1/admin/requests/"+st.ID+"/approve", map[string]any{})

	got := <-statusDone

	var decided wire.RequestStatus

	err := json.Unmarshal(got.body, &decided)
	if err != nil || decided.Status != wire.StatusApproved {
		t.Errorf("long-polled status = %d %s, want approved", got.code, got.body)
	}

	set := <-setDone

	parsed, err := keys.VerifyGrantSet(string(set.body), f.signPub, publicURL, "agent-one", testNonce, time.Now())
	if err != nil || parsed.Version <= version || len(parsed.Grants) != 1 {
		t.Errorf("long-polled grant set = %+v, %v", parsed, err)
	}

	if waited := time.Since(start); waited > 5*time.Second {
		t.Errorf("polls returned %s after the decision; they must wake on it", waited)
	}
}

func jsonNumber(v uint64) string {
	return strconv.FormatUint(v, 10)
}

func TestDecisionsSurviveARestart(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	_, st := f.ask("agent-one", apiReq())
	f.adminPost("/v1/admin/requests/"+st.ID+"/approve", map[string]any{})

	f.api.Close()
	f.admin.Close()
	f.start()

	set := f.grantSet("agent-one")
	if len(set.Grants) != 1 || set.Grants[0].Request != st.ID {
		t.Errorf("grant set after restart = %+v, want the approved grant", set)
	}

	info, err := os.Stat(filepath.Join(f.dir, "state.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("state file mode = %v (%v), want 0600", info.Mode().Perm(), err)
	}
}

func TestAChangeThatCannotBeSavedIsRefusedAndNotKept(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	_, st := f.ask("agent-one", apiReq())
	_, approved := f.adminPost("/v1/admin/requests/"+st.ID+"/approve", map[string]any{})
	_, waiting := f.ask("agent-one", wire.Request{Host: "docs.example.com", Reason: "read the docs"})

	// A non-empty directory where the state file goes fails the rename, even as root.
	state := filepath.Join(f.dir, "state.json")

	err := os.Remove(state)
	if err == nil {
		err = os.MkdirAll(filepath.Join(state, "blocker"), 0o700)
	}

	if err != nil {
		t.Fatal(err)
	}

	code, _ := f.adminPost("/v1/admin/grants/"+approved.GrantID+"/revoke", map[string]any{})
	if code != http.StatusServiceUnavailable {
		t.Errorf("revoke with an unwritable state file = %d, want 503", code)
	}

	code, _ = f.adminPost("/v1/admin/requests/"+waiting.ID+"/approve", map[string]any{})
	if code != http.StatusServiceUnavailable {
		t.Errorf("approve with an unwritable state file = %d, want 503", code)
	}

	// What is signed is what a restart would load: the revoke and approval did not happen.
	set := f.grantSet("agent-one")
	if len(set.Grants) != 1 || set.Grants[0].Request != st.ID {
		t.Errorf("grant set = %+v, want only the grant that was saved", set.Grants)
	}
}

func TestAGrantTheConfigNowForbidsIsNeitherApprovedNorSignedAfterARestart(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	_, st := f.ask("agent-one", apiReq())
	f.adminPost("/v1/admin/requests/"+st.ID+"/approve", map[string]any{})
	_, waiting := f.ask("agent-one", wire.Request{Host: "docs.example.com", Reason: "read the docs"})

	f.api.Close()
	f.admin.Close()

	stricter := strings.Replace(baseConfig, "never: [paste.example]", "never: [paste.example, example.com]", 1)
	if stricter == baseConfig {
		t.Fatal("the never list in baseConfig moved; update this test")
	}

	writeFile(t, filepath.Join(f.dir, "approver.yaml"), strings.ReplaceAll(stricter, "DIR", f.dir))
	f.start()

	if set := f.grantSet("agent-one"); len(set.Grants) != 0 {
		t.Errorf("grant set = %+v, want the now forbidden grant withheld", set.Grants)
	}

	code, _ := f.adminPost("/v1/admin/requests/"+waiting.ID+"/approve", map[string]any{})
	if code != http.StatusBadRequest {
		t.Errorf("approving a request for a now forbidden host = %d, want 400", code)
	}
}

func TestEveryResponseCarriesTheSecurityHeaders(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	resp, err := http.Get(f.api.URL + "/healthz") //nolint:noctx // test
	if err != nil {
		t.Fatal(err)
	}

	_ = resp.Body.Close()

	for header, want := range map[string]string{
		"X-Content-Type-Options":    "nosniff",
		"X-Frame-Options":           "DENY",
		"Cache-Control":             "no-store",
		"Strict-Transport-Security": "max-age=31536000",
	} {
		if got := resp.Header.Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}

	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("Content-Security-Policy = %q", csp)
	}
}

func TestAConfigThatCouldNotBeEnforcedIsRefused(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	newKeyFiles(t, filepath.Join(dir, "signing.pem"))

	base := "publicUrl: https://grants.example.test\nsigningKeyFile: " + dir + "/signing.pem\nadminSocket: /run/x.sock\n"
	workload := "workloads:\n  - name: a\n    issuer: k8s\n    subject: system:serviceaccount:ns:a\n"
	issuer := "issuers:\n  - name: k8s\n    issuer: https://k8s.example.test\n    audience: grants\n"

	cases := map[string]string{
		"no signing key": strings.Replace(base, "signingKeyFile: "+dir+"/signing.pem\n", "", 1) +
			issuer + workload,
		"no way to approve":          strings.Replace(base, "adminSocket: /run/x.sock\n", "", 1) + issuer + workload,
		"a plain-HTTP public URL":    strings.Replace(base, "https://grants", "http://grants", 1) + issuer + workload,
		"a public URL with a path":   strings.Replace(base, "example.test", "example.test/grants", 1) + issuer + workload,
		"a workload with no subject": base + issuer + "workloads:\n  - name: a\n    issuer: k8s\n",
		"an unknown issuer":          base + "workloads:\n  - name: a\n    issuer: nope\n    subject: s\n",
		"self with no token key":     base + "workloads:\n  - name: a\n    issuer: self\n    subject: a\n",
		"an approver with no kind":   base + issuer + workload + "approvers: [alice@example.com]\n",
		"a malformed port":           base + issuer + workload + "defaults:\n  ports: ['443']\n",
		"a repeated workload":        base + issuer + workload + "  - name: a\n    issuer: k8s\n    subject: x\n",
		"an unknown field":           base + issuer + workload + "allowAll: true\n",
		"no workloads":               base + issuer,
		"a bearer token with no CA": base + "issuers:\n  - name: k8s\n    issuer: https://k8s.example.test\n" +
			"    audience: grants\n    bearerTokenFile: /var/run/token\n" + workload,
		"oidc on plain HTTP": strings.Replace(base, "https://grants.example.test", "http://127.0.0.1:8080", 1) + issuer +
			workload + "oidc:\n  issuer: https://idp.example.test\n  clientId: grants\n",
		"oidc without approvers": base + issuer + workload +
			"oidc:\n  issuer: https://idp.example.test\n  clientId: g\n",
		"a negative request limit":          base + issuer + workload + "defaults:\n  maxPending: -1\n",
		"no pending requests":               base + issuer + workload + "defaults:\n  maxPending: 0\n",
		"no requests an hour":               base + issuer + workload + "defaults:\n  maxPerHour: 0\n",
		"grants of no length":               base + issuer + workload + "defaults:\n  maxMinutes: 0\n",
		"a workload's grants of no length":  base + issuer + workload + "    maxMinutes: 0\n",
		"a request lifetime under a minute": base + issuer + workload + "defaults:\n  requestLifetime: 10s\n",
	}

	for name, config := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "approver.yaml")
			writeFile(t, path, config)

			_, err := approver.LoadConfig(path)
			if err == nil {
				t.Fatalf("LoadConfig accepted:\n%s", config)
			}

			// A typo in a case's own keys must not pass as the rejection it means to test.
			if name != "an unknown field" && strings.Contains(err.Error(), "not found in type") {
				t.Errorf("rejected for an unknown field, not for %s: %v", name, err)
			}
		})
	}
}

// Admin decisions are authenticated by the socket's file permissions alone, so
// they must never be routed on the network listener a workload can reach.
func TestTheAdminAPIIsNotServedOnTheNetwork(t *testing.T) {
	t.Parallel()

	f := newFixture(t)

	_, st := f.ask("agent-one", apiReq())

	for _, path := range []string{"/v1/admin/requests", "/v1/admin/requests/" + st.ID + "/approve"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			code, _ := do(t, method, f.api.URL+path, f.token("agent-one"), map[string]int{"minutes": 5})
			if code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s on the network listener = %d, want 404", method, path, code)
			}
		}
	}

	if _, again := f.ask("agent-one", apiReq()); again.Status != wire.StatusPending {
		t.Errorf("request became %s through the network listener", again.Status)
	}
}
