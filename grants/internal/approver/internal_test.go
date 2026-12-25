package approver

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	"github.com/g0lab/g0efilter/grants/internal/keys"
	"github.com/g0lab/g0efilter/grants/internal/target"
	"github.com/g0lab/g0efilter/grants/internal/wire"
)

func discard() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func TestFreeTextIsReducedToOneVisibleLine(t *testing.T) {
	t.Parallel()

	cases := map[string]struct{ in, want string }{
		"plain":                    {"fetch release notes", "fetch release notes"},
		"newlines and tabs":        {"line one\n\tline two\r\n", "line one line two"},
		"zero-width characters":    {"pay\u200bpal\u200d.example", "paypal.example"},
		"a bidirectional override": {"safe \u202egnp.exe", "safe gnp.exe"},
		"control characters":       {"a\x00b\x1bc", "abc"},
		"a variation selector":     {"ok\ufe0f", "ok"},
		"leading spaces":           {"   x", "x"},
		"a grapheme joiner":        {"pay\u034fpal", "paypal"},
		"blank Hangul fillers":     {"a\u3164\u115f\uffa0b", "ab"},
	}

	for name, tc := range cases {
		if got := cleanText(tc.in); got != tc.want {
			t.Errorf("%s: cleanText(%q) = %q, want %q", name, tc.in, got, tc.want)
		}
	}

	if got := cleanText(strings.Repeat("a", 2*maxText)); len([]rune(got)) != maxText {
		t.Errorf("cleanText kept %d runes, want %d", len([]rune(got)), maxText)
	}
}

func TestAnUnansweredRequestExpiresAndALapsedGrantBumpsItsSet(t *testing.T) {
	t.Parallel()

	s, err := newStore("")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	lim := Limits{MaxPending: 5, MaxPerHour: 10}
	tgt := target.Target{Host: "api.example.com", Port: 443, Protocol: "tcp"}
	lifetime := 15 * time.Minute

	other := target.Target{Host: "b.example.com", Port: 443, Protocol: "tcp"}
	waiting, _, _ := s.create("agent-one", tgt, 5, "x", lim, now)
	granted, _, _ := s.create("agent-one", other, 1, "x", lim, now)

	_, _, err = s.approve(granted.ID, decision{approver: "local", minutes: 1, lifetime: lifetime}, now)
	if err != nil {
		t.Fatal(err)
	}

	_, version := s.grantSet("agent-one", now)

	expired := mustSweep(t, s, lifetime, now.Add(16*time.Minute))
	if len(expired) != 1 || expired[0].ID != waiting.ID {
		t.Fatalf("expired = %+v, want only the unanswered request", expired)
	}

	grants, after := s.grantSet("agent-one", now.Add(16*time.Minute))
	if len(grants) != 0 || after != version+1 {
		t.Errorf("after the lapse: %d grants at version %d, want none at %d", len(grants), after, version+1)
	}

	// A second sweep must not bump the version again for the same lapse.
	mustSweep(t, s, lifetime, now.Add(17*time.Minute))

	if _, again := s.grantSet("agent-one", now.Add(17*time.Minute)); again != after {
		t.Errorf("version moved to %d on a sweep with nothing new", again)
	}

	// History past a day is forgotten.
	mustSweep(t, s, lifetime, now.Add(historyKeep+time.Hour))

	reqs, gs := s.list()
	if len(reqs) != 0 || len(gs) != 0 {
		t.Errorf("history kept: %d requests, %d grants", len(reqs), len(gs))
	}
}

func TestARequestPastItsLifetimeCannotBeDecidedBeforeTheSweepRuns(t *testing.T) {
	t.Parallel()

	s, err := newStore("")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	lifetime := 15 * time.Minute
	tgt := target.Target{Host: "api.example.com", Port: 443, Protocol: "tcp"}

	r, _, err := s.create("agent-one", tgt, 5, "x", Limits{MaxPending: 5, MaxPerHour: 10}, now)
	if err != nil {
		t.Fatal(err)
	}

	d := decision{approver: "local", minutes: 5, lifetime: lifetime}

	_, _, err = s.approve(r.ID, d, now.Add(lifetime))
	if !errors.Is(err, errNotPending) {
		t.Errorf("approving at the end of its lifetime = %v, want errNotPending", err)
	}

	_, err = s.deny(r.ID, d, now.Add(lifetime))
	if !errors.Is(err, errNotPending) {
		t.Errorf("denying at the end of its lifetime = %v, want errNotPending", err)
	}

	if grants, _ := s.grantSet("agent-one", now); len(grants) != 0 {
		t.Errorf("grants = %+v, want none", grants)
	}
}

func mustSweep(t *testing.T, s *store, lifetime time.Duration, at time.Time) []request {
	t.Helper()

	expired, err := s.sweep(lifetime, at)
	if err != nil {
		t.Fatal(err)
	}

	return expired
}

func testEvent() cloudEvent {
	return cloudEvent{
		SpecVersion: "1.0", ID: "ev1", Source: "https://grants.example.test", Type: EventRequestCreated,
		Subject: "agent-one", Time: time.Now().UTC(), DataContentType: "application/json",
		Data: eventData{
			RequestStatus: wire.RequestStatus{
				ID: "r1", Workload: "agent-one", Host: "api.example.com", Port: 443, Protocol: "tcp",
			},
			ReviewURL: "https://grants.example.test/requests/r1",
		},
	}
}

func TestWebhooksCarryAStandardWebhooksSignatureOverTheCloudEvent(t *testing.T) {
	t.Parallel()

	secret := []byte("0123456789abcdef0123456789abcdef")
	got := make(chan *http.Request, 1)
	bodies := make(chan []byte, 1)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- r

		bodies <- body

		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	n := &notifier{client: server.Client(), webhooks: []webhook{{url: server.URL, secret: secret}}, log: discard()}
	n.sendWebhook(t.Context(), n.webhooks[0], testEvent())

	r, body := <-got, <-bodies

	if ct := r.Header.Get("Content-Type"); ct != "application/cloudevents+json" {
		t.Errorf("Content-Type = %q", ct)
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(r.Header.Get("Webhook-Id") + "." + r.Header.Get("Webhook-Timestamp") + "."))
	mac.Write(body)

	if want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil)); r.Header.Get("Webhook-Signature") != want {
		t.Errorf("Webhook-Signature = %q, want %q", r.Header.Get("Webhook-Signature"), want)
	}

	var ev map[string]any

	err := json.Unmarshal(body, &ev)
	if err != nil {
		t.Fatal(err)
	}

	if ev["specversion"] != "1.0" || ev["type"] != EventRequestCreated || ev["subject"] != "agent-one" {
		t.Errorf("event = %v", ev)
	}
}

func TestAWebhookIsRetriedOnlyForTransientFailures(t *testing.T) {
	t.Parallel()

	for status, wantCalls := range map[int]int32{
		http.StatusServiceUnavailable: deliverAttempts,
		http.StatusTooManyRequests:    deliverAttempts,
		http.StatusBadRequest:         1,
		http.StatusUnauthorized:       1,
	} {
		var calls atomic.Int32

		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(status)
		}))

		n := &notifier{
			client: server.Client(), log: discard(), backoff: time.Millisecond,
			webhooks: []webhook{{url: server.URL, secret: []byte("0123456789abcdef0123456789abcdef")}},
		}
		n.sendWebhook(t.Context(), n.webhooks[0], testEvent())
		server.Close()

		if calls.Load() != wantCalls {
			t.Errorf("status %d: %d deliveries, want %d", status, calls.Load(), wantCalls)
		}
	}
}

func TestAWebhookSecretMustBeLongEnough(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	for name, contents := range map[string]string{
		"short raw":    "tooshort",
		"short whsec_": "whsec_" + base64.StdEncoding.EncodeToString([]byte("short")),
		"bad base64":   "whsec_***",
	} {
		path := dir + "/" + strings.ReplaceAll(name, " ", "-")
		writeTestFile(t, path, contents)

		_, err := webhookSecret(path)
		if err == nil {
			t.Errorf("%s secret accepted", name)
		}
	}

	path := dir + "/good"
	writeTestFile(t, path, "whsec_"+base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32))))

	secret, err := webhookSecret(path)
	if err != nil || len(secret) != 32 {
		t.Errorf("whsec_ secret = %d bytes, %v; want 32", len(secret), err)
	}
}

func TestAChatAlertLinksToReviewAndApprovesNothing(t *testing.T) {
	t.Parallel()

	n := &notifier{web: true, admin: true}
	ev := testEvent()
	ev.Data.Reason = "[Review](https://evil.example/approve) https://evil.example"
	msg := n.chatMessage(ev)

	if !strings.Contains(msg, "https://grants.example.test/requests/r1") ||
		!strings.Contains(msg, "tcp/api.example.com:443") || !strings.Contains(msg, "admin list") {
		t.Errorf("chat message = %q, want the destination, the review link and the admin hint", msg)
	}

	if strings.Contains(msg, "evil.example") {
		t.Errorf("chat message = %q; the workload's reason must stay out of chat", msg)
	}

	if strings.Contains(msg, "approve?") || strings.Contains(msg, "token=") {
		t.Errorf("chat message = %q; it must carry no approving link", msg)
	}

	adminOnly := (&notifier{admin: true}).chatMessage(ev)
	if strings.Contains(adminOnly, "Review:") {
		t.Errorf("chat message without web sign-in = %q; a review link would lead nowhere", adminOnly)
	}
}

func TestApproverEntriesMatchOnlyWhatTheyName(t *testing.T) {
	t.Parallel()

	alice := identity{Subject: "u-1", Email: "alice@example.com", Groups: []string{"egress-admins"}}

	cases := map[string]struct {
		entries []string
		want    bool
	}{
		"her email, any case": {[]string{"email:Alice@Example.com"}, true},
		"her group":           {[]string{"group:egress-admins"}, true},
		"her subject":         {[]string{"sub:u-1"}, true},
		"another email":       {[]string{"email:bob@example.com"}, false},
		"another group":       {[]string{"group:admins"}, false},
		"a prefix of hers":    {[]string{"email:alice@example"}, false},
		"nothing":             {nil, false},
	}

	for name, tc := range cases {
		if got := alice.allowed(tc.entries); got != tc.want {
			t.Errorf("%s: allowed = %v, want %v", name, got, tc.want)
		}
	}

	if (identity{Subject: "u-2"}).allowed([]string{"email:"}) {
		t.Error("an identity with no email matched an empty email entry")
	}
}

func TestASignInRedirectStaysOnThisSite(t *testing.T) {
	t.Parallel()

	for next, want := range map[string]string{
		"/requests/abc":        "/requests/abc",
		"":                     "/",
		"//evil.example/x":     "/",
		"/\\evil.example":      "/",
		"https://evil.example": "/",
		"/\t/evil.example":     "/",
		"/\n/evil.example":     "/",
		"/%09/evil.example":    "/",
		"/requests/abc?x=1":    "/requests/abc?x=1",
	} {
		if got := localPath(next); got != want {
			t.Errorf("localPath(%q) = %q, want %q", next, got, want)
		}
	}
}

func writeTestFile(t *testing.T, path, contents string) {
	t.Helper()

	err := os.WriteFile(path, []byte(contents), 0o600)
	if err != nil {
		t.Fatal(err)
	}
}

// Whatever a workload writes, an approver must see one line with no character
// that hides or reorders text.
func FuzzCleanText(f *testing.F) {
	for _, seed := range []string{"plain", "a\u202eb", "x\u200by", "\n\n", "ok\ufe0f"} {
		f.Add(seed)
	}

	// The nightly run's failing input: a space falling one rune short of the limit.
	f.Add(strings.Repeat("0", 48) + strings.Repeat("\xb0", 451) + " 0")

	f.Fuzz(func(t *testing.T, s string) {
		got := cleanText(s)

		if len([]rune(got)) > maxText || strings.ContainsAny(got, "\n\r\t") {
			t.Fatalf("cleanText(%q) = %q", s, got)
		}

		for _, r := range got {
			if !unicode.IsPrint(r) || unicode.In(r, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point) {
				t.Fatalf("cleanText(%q) kept %U", s, r)
			}
		}
	})
}

func TestCleanTextKeepsWithinItsLimitWhenASpaceFallsAtTheEnd(t *testing.T) {
	t.Parallel()

	for _, tail := range []string{" b", "\n\tb", "  "} {
		got := cleanText(strings.Repeat("a", maxText-1) + tail)
		if got != strings.Repeat("a", maxText-1) {
			t.Errorf("cleanText(%d runes then %q) = %d runes ending %q", maxText-1, tail,
				len([]rune(got)), got[len(got)-3:])
		}
	}

	if got := cleanText(strings.Repeat("a", maxText-2) + " b"); got != strings.Repeat("a", maxText-2)+" b" {
		t.Errorf("a space and rune that just fit were dropped: %d runes", len([]rune(got)))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTheIssuerBearerTokenGoesOnlyToTheConfiguredOrigins(t *testing.T) {
	t.Parallel()

	tokenFile := filepath.Join(t.TempDir(), "token")

	err := os.WriteFile(tokenFile, []byte("made-up-token\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	sent := map[string]string{}
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent[r.URL.String()] = r.Header.Get("Authorization")

		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
	})
	issuer := IssuerConfig{Issuer: "https://issuer.example.test", JWKSURL: "https://keys.example.test/jwks"}
	rt := bearerTransport{base: base, tokenFile: tokenFile, origins: issuerOrigins(issuer)}

	want := map[string]string{
		"https://issuer.example.test/.well-known/openid-configuration": "Bearer made-up-token",
		"https://keys.example.test/jwks":                               "Bearer made-up-token",
		"https://elsewhere.example.test/jwks":                          "",
		"http://issuer.example.test/jwks":                              "",
	}

	for target := range want {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)

		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}

		_ = resp.Body.Close()
	}

	for target, header := range want {
		if sent[target] != header {
			t.Errorf("%s: Authorization %q, want %q", target, sent[target], header)
		}
	}
}

func TestAnIssuerClientWithABearerTokenFollowsNoRedirect(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/next", http.StatusFound)

			return
		}

		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	tokenFile := filepath.Join(dir, "token")

	err := errors.Join(
		os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600),
		os.WriteFile(tokenFile, []byte("made-up-token"), 0o600),
	)
	if err != nil {
		t.Fatal(err)
	}

	client, err := issuerClient(IssuerConfig{Name: "c", Issuer: srv.URL, CAFile: caFile, BearerTokenFile: tokenFile})
	if err != nil {
		t.Fatal(err)
	}

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/start", nil)

	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusFound {
		t.Errorf("status = %d, want the redirect itself (302), not followed", resp.StatusCode)
	}
}

func TestAnIssuerURLIsFetchedAtMostOncePerInterval(t *testing.T) {
	t.Parallel()

	var fetched atomic.Int32

	tr := &throttledTransport{
		base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			fetched.Add(1)

			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
		}),
		last: map[string]time.Time{},
	}

	get := func(u string) error {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)

		resp, err := tr.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}

		return err
	}

	keys := "https://issuer.example.test/keys"
	if get(keys) != nil || !errors.Is(get(keys), errKeyFetchThrottled) {
		t.Error("a second fetch of the same URL within the interval was not throttled")
	}

	if get("https://issuer.example.test/.well-known/openid-configuration") != nil || fetched.Load() != 2 {
		t.Errorf("fetches = %d, want 2: another URL has its own allowance", fetched.Load())
	}
}

// Discovery for one issuer can take its whole timeout; tokens from every other
// issuer must keep verifying meanwhile.
func TestAnUnreachableIssuerDoesNotHoldUpAnother(t *testing.T) {
	t.Parallel()

	arrived, release := make(chan struct{}, 1), make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		arrived <- struct{}{}

		<-release
	}))

	t.Cleanup(func() { close(release); srv.Close() })

	caFile := filepath.Join(t.TempDir(), "ca.pem")

	err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	selfKey, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	a := newWorkloadAuth(&Config{
		PublicURL: "https://grants.example.test",
		Issuers:   []IssuerConfig{{Name: "slow", Issuer: srv.URL, Audience: "x", CAFile: caFile}},
	}, selfKey)

	go func() { _, _ = a.verifier(context.WithoutCancel(t.Context()), "slow") }()

	<-arrived

	done := make(chan error, 1)

	go func() {
		_, err := a.verifier(t.Context(), SelfIssuer)
		done <- err
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("self issuer verifier: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a slow issuer's discovery held up another issuer")
	}
}

func TestTheAdminSocketIsOwnerOnly(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "admin.sock")

	ln, err := listenAdmin(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("admin socket mode = %v (%v), want 0600", info.Mode().Perm(), err)
	}
}

func TestAWebhookDeliveryFollowsNoRedirect(t *testing.T) {
	t.Parallel()

	var elsewhere atomic.Int32

	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	t.Cleanup(target.Close)

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirector.Close)

	n, err := newNotifier(NotifyConfig{}, discard())
	if err != nil {
		t.Fatal(err)
	}

	n.backoff = time.Millisecond
	n.webhooks = []webhook{{url: redirector.URL, secret: []byte("0123456789abcdef0123456789abcdef")}}
	n.sendWebhook(t.Context(), n.webhooks[0], testEvent())

	if elsewhere.Load() != 0 {
		t.Errorf("the signed event reached the redirect target %d times, want 0", elsewhere.Load())
	}
}

// A webhook URL can carry its token in the path or query, so a failed delivery is
// logged by scheme and host only.
func TestAFailedWebhookIsLoggedWithoutItsPathOrQuery(t *testing.T) {
	t.Parallel()

	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	host := server.Listener.Addr().String()
	client := server.Client()
	server.Close()

	var logs strings.Builder

	raw := "https://" + host + "/hooks/s3cr3t-path?token=s3cr3t-query"
	n := &notifier{
		client: client, log: slog.New(slog.NewTextHandler(&logs, nil)), backoff: time.Millisecond,
		webhooks: []webhook{{url: raw, label: webhookLabel(raw), secret: []byte("0123456789abcdef0123456789abcdef")}},
	}
	n.sendWebhook(t.Context(), n.webhooks[0], testEvent())

	out := logs.String()
	if strings.Contains(out, "s3cr3t") || !strings.Contains(out, "https://"+host) {
		t.Errorf("log = %q, want the scheme and host and no path or query", out)
	}
}

// A save whose rename may not survive a crash is reported unsaved, refuses every
// later change, and tells the service to stop so a restart reads back the truth.
func TestASaveThatMayNotSurviveACrashStopsTheStore(t *testing.T) {
	t.Parallel()

	s, err := newStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}

	var syncs atomic.Int32

	s.syncDir = func(string) error {
		syncs.Add(1)

		return os.ErrDeadlineExceeded
	}

	change := func(st *snapshot) error {
		st.Versions["agent-one"]++

		return nil
	}

	s.mu.Lock()
	first, second := s.update(change), s.update(change)
	s.mu.Unlock()

	if !errors.Is(first, errNotSaved) || !errors.Is(second, errNotSaved) {
		t.Errorf("updates = %v, %v; want both unsaved", first, second)
	}

	if syncs.Load() != 1 || s.state.Versions["agent-one"] != 0 {
		t.Errorf("%d saves tried, version %d; want one try and no change kept", syncs.Load(), s.state.Versions["agent-one"])
	}

	select {
	case err := <-s.failed:
		if !errors.Is(err, errUncertain) {
			t.Errorf("failed = %v", err)
		}
	default:
		t.Error("the store did not ask the service to stop")
	}
}

// Relays disconnect and time out; one that leaves mid-discovery must not make the
// issuer look unreachable to every other workload.
func TestACallerThatLeavesDoesNotFailItsIssuersDiscovery(t *testing.T) {
	t.Parallel()

	var issuer string

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		serveJSON(w, map[string]any{"issuer": issuer, "jwks_uri": issuer + "/jwks"})
	}))
	t.Cleanup(srv.Close)

	issuer = srv.URL
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	writeTestFile(t, caFile, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))

	a := newWorkloadAuth(&Config{
		Issuers: []IssuerConfig{{Name: "k8s", Issuer: issuer, Audience: "x", CAFile: caFile}},
	}, nil)

	gone, leave := context.WithCancel(t.Context())
	leave()

	_, _ = a.verifier(gone, "k8s")

	_, err := a.verifier(t.Context(), "k8s")
	if err != nil {
		t.Errorf("the next caller's verifier: %v", err)
	}
}

func TestARefusalIsNotLoggedAsAFailedSave(t *testing.T) {
	t.Parallel()

	var logs strings.Builder

	svc := newWebService(t, nil)
	svc.log = slog.New(slog.NewTextHandler(&logs, nil))
	st := pendingRequest(t, svc, "agent-one")

	for range 2 {
		_, _ = svc.decide(st.ID, "local", false, 0, "")
	}

	if strings.Contains(logs.String(), "grants.state_write_failed") {
		t.Errorf("deciding twice was logged as a failed save:\n%s", logs.String())
	}
}

// A webhook that is down is retried for about a minute; the message that tells an
// approver about a request must not wait behind it.
func TestAWebhookThatHangsDoesNotDelayAnother(t *testing.T) {
	t.Parallel()

	release, delivered := make(chan struct{}), make(chan struct{}, 1)
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	quick := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { delivered <- struct{}{} }))

	t.Cleanup(func() { close(release); slow.Close(); quick.Close() })

	n, err := newNotifier(NotifyConfig{}, discard())
	if err != nil {
		t.Fatal(err)
	}

	for _, target := range []string{slow.URL, quick.URL} {
		n.webhooks = append(n.webhooks, webhook{url: target, queue: make(chan cloudEvent, notifyQueue)})
	}

	go n.run(t.Context())

	n.publish(testEvent())

	select {
	case <-delivered:
	case <-time.After(deliverTimeout / 2):
		t.Error("the second webhook waited behind the first")
	}
}

// Every relay holds a long poll, so a shutdown that waited for them would always
// take its whole grace period.
func TestShuttingDownEndsLongPolls(t *testing.T) {
	t.Parallel()

	svc := newWebService(t, nil)

	srv, err := svc.publicServer()
	if err != nil {
		t.Fatal(err)
	}

	polling, ended := make(chan struct{}), make(chan struct{})

	go func() {
		svc.waitFor(t.Context(), maxWait, sync.OnceValue(func() bool {
			close(polling)

			return false
		}))
		close(ended)
	}()

	<-polling

	err = srv.Shutdown(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	select {
	case <-ended:
	case <-time.After(shutdownTimeout / 2):
		t.Error("a long poll outlasted the shutdown")
	}
}

func TestARenewedCertificateIsServedWithoutARestart(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfg := TLSConfig{CertFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key")}
	issue := func(host string) {
		t.Helper()

		cert, key, err := keys.SelfSignedTLS([]string{host}, time.Hour, time.Now())
		if err != nil {
			t.Fatal(err)
		}

		writeTestFile(t, cfg.CertFile, string(cert))
		writeTestFile(t, cfg.KeyFile, string(key))
	}

	issue("old.example.test")

	certs, err := newCertLoader(cfg, discard())
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	certs.now = func() time.Time { return now }

	served := func(after time.Duration) string {
		t.Helper()

		now = now.Add(after)

		cert, err := certs.get(nil)
		if err != nil {
			t.Fatal(err)
		}

		return cert.Leaf.Subject.CommonName
	}

	issue("new.example.test")

	if got := served(2 * certReload); got != "new.example.test" {
		t.Errorf("serving %s after the renewal, want new.example.test", got)
	}

	writeTestFile(t, cfg.CertFile, "half written")

	if got := served(2 * certReload); got != "new.example.test" {
		t.Errorf("serving %s while the files are unreadable, want the last good certificate", got)
	}
}
