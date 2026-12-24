//nolint:testpackage // drives the relay's sync and local API against a real approval service
package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/agent/policy"
	"github.com/g0lab/g0efilter/grants/internal/approver"
	"github.com/g0lab/g0efilter/grants/internal/keys"
	"github.com/g0lab/g0efilter/grants/internal/wire"
)

func discard() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func bareRelay(t *testing.T) *Relay {
	t.Helper()

	r := &Relay{
		cfg:     Config{GrantsPath: filepath.Join(t.TempDir(), "grants.yaml"), MaxMinutes: 60},
		log:     discard(),
		now:     time.Now,
		changed: make(chan struct{}),
	}
	r.applied = agentApplying(r.cfg.GrantsPath)

	return r
}

// agentApplying stands in for g0efilter's health socket: it reports in force
// whatever grants file is on disk, as an agent that accepts every file would.
func agentApplying(path string) func(context.Context) (string, error) {
	return func(context.Context) (string, error) { return policy.HashGrantsFile(path) }
}

func TestTheRelayWritesOnlyGrantsTheAgentWouldApply(t *testing.T) {
	t.Parallel()

	r := bareRelay(t)
	soon := time.Now().Add(5 * time.Minute).UTC().Truncate(time.Second)

	set := wire.GrantSet{Version: 1, Grants: []wire.Grant{
		{ID: "ok", Host: "api.example.com", Port: 443, Protocol: "tcp", Expires: soon},
		{ID: "lapsed", Host: "old.example.com", Port: 443, Protocol: "tcp", Expires: time.Now().Add(-time.Minute)},
		{ID: "too-long", Host: "long.example.com", Port: 443, Protocol: "tcp", Expires: time.Now().Add(3 * time.Hour)},
		{ID: "wildcard", Host: "*.example.com", Port: 443, Protocol: "tcp", Expires: soon},
		{ID: "ip", Host: "192.0.2.1", Port: 443, Protocol: "tcp", Expires: soon},
	}}

	err := r.apply(t.Context(), set)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}

	grants, hash, err := policy.ReadGrants(r.cfg.GrantsPath)
	if err != nil {
		t.Fatalf("the agent could not read the relay's file: %v", err)
	}

	if len(grants) != 1 || grants[0].Entry != "tcp/api.example.com:443" || !grants[0].Expires.Equal(soon) {
		t.Errorf("grants file = %+v, want only tcp/api.example.com:443", grants)
	}

	if hash != r.written {
		t.Errorf("relay recorded hash %q, file hashes to %q", r.written, hash)
	}

	entries, _ := os.ReadDir(filepath.Dir(r.cfg.GrantsPath))
	if len(entries) != 1 {
		t.Errorf("the grants directory holds %d files, want only the grants file (no temp files)", len(entries))
	}
}

// A relay cut off from the approval service cannot see a revocation, so it keeps
// grants only while the last signed set it verified is fresh.
func TestGrantsAreWithdrawnOnceTheLastSetExpiresWithoutAnother(t *testing.T) {
	t.Parallel()

	r := bareRelay(t)
	now := time.Now()
	set := wire.GrantSet{Version: 3, Expiry: now.Add(time.Minute).Unix(), Grants: []wire.Grant{
		{ID: "a", Host: "api.example.com", Port: 443, Protocol: "tcp", Expires: now.Add(30 * time.Minute)},
	}}

	err := r.apply(t.Context(), set)
	if err != nil {
		t.Fatal(err)
	}

	r.withdrawIfStale(t.Context())

	kept, _, _ := policy.ReadGrants(r.cfg.GrantsPath)
	if len(kept) != 1 {
		t.Fatalf("grants while the set is fresh = %+v, want the one grant kept", kept)
	}

	r.now = func() time.Time { return now.Add(2 * time.Minute) }
	r.withdrawIfStale(t.Context())

	grants, _, err := policy.ReadGrants(r.cfg.GrantsPath)
	if err != nil || len(grants) != 0 {
		t.Errorf("grants after the set expired = %+v, %v; want none", grants, err)
	}

	if _, _, synced := r.state(); synced {
		t.Error("the relay still reports itself synced after withdrawing")
	}
}

func TestEachGrantKeepsTheProtocolAndPortItWasApprovedFor(t *testing.T) {
	t.Parallel()

	r := bareRelay(t)
	soon := time.Now().Add(5 * time.Minute).UTC().Truncate(time.Second)

	set := wire.GrantSet{Grants: []wire.Grant{
		{ID: "a", Host: "api.example.com", Port: 443, Protocol: "tcp", Expires: soon},
		{ID: "b", Host: "api.example.com", Port: 443, Protocol: "tcp", Expires: soon.Add(time.Minute)},
		{ID: "c", Host: "api.example.com", Port: 8443, Protocol: "tcp", Expires: soon},
	}}

	err := r.apply(t.Context(), set)
	if err != nil {
		t.Fatal(err)
	}

	grants, _, err := policy.ReadGrants(r.cfg.GrantsPath)
	if err != nil || len(grants) != 2 ||
		grants[0].Entry != "tcp/api.example.com:443" || !grants[0].Expires.Equal(soon.Add(time.Minute)) ||
		grants[1].Entry != "tcp/api.example.com:8443" {
		t.Errorf("grants = %+v, %v; want one entry per port, the later expiry winning", grants, err)
	}
}

func TestTheRelayListensOnlyWhereTheWorkloadIs(t *testing.T) {
	t.Parallel()

	for addr, ok := range map[string]bool{
		"127.0.0.1:65200":      true,
		"[::1]:65200":          true,
		"unix:/run/relay.sock": true,
		"0.0.0.0:65200":        false,
		":65200":               false,
		"192.0.2.1:65200":      false,
		"unix:relative.sock":   false,
		"localhost:65200":      false,
	} {
		err := validListen(addr)
		if (err == nil) != ok {
			t.Errorf("validListen(%q) = %v, want ok=%v", addr, err, ok)
		}
	}
}

func TestTheRelayTalksToTheApprovalServiceOverHTTPSOnly(t *testing.T) {
	t.Parallel()

	base := Config{
		Workload: "a", TokenFile: "t", PublicKeyFile: "k", GrantsPath: "g", Listen: "127.0.0.1:1",
		FilterHealth: "/run/g0efilter/health.sock",
	}

	for u, ok := range map[string]bool{
		"https://grants.example.com":     true,
		"http://127.0.0.1:8080":          true,
		"http://grants.example.com":      false,
		"https://grants.example.com/api": false,
		"grants.example.com":             false,
	} {
		cfg := base
		cfg.ApproverURL = u

		err := cfg.validate()
		if (err == nil) != ok {
			t.Errorf("approver URL %q: validate = %v, want ok=%v", u, err, ok)
		}
	}
}

func TestTheRelayTrustsOnlyTheFiltersHealthSocketFile(t *testing.T) {
	t.Parallel()

	base := Config{
		ApproverURL: "https://grants.example.com", Workload: "a", TokenFile: "t", PublicKeyFile: "k", GrantsPath: "g",
		Listen: "127.0.0.1:1",
	}

	for socket, ok := range map[string]bool{
		"/run/g0efilter/health.sock":          true,
		"@g0efilter-health-65080-65443-65053": false,
		"run/g0efilter/health.sock":           false,
		"":                                    false,
	} {
		cfg := base
		cfg.FilterHealth = socket

		err := cfg.validate()
		if (err == nil) != ok {
			t.Errorf("filter health %q: validate = %v, want ok=%v", socket, err, ok)
		}
	}
}

// stack runs a real approval service over TLS and a relay against it.
type stack struct {
	relay    *Relay
	local    *httptest.Server
	admin    *httptest.Server
	tokenKey ed25519.PrivateKey
}

func newStack(t *testing.T) *stack {
	t.Helper()

	dir := t.TempDir()
	publicURL, admin, tokenKey := startApprover(t, dir)

	token, err := keys.IssueWorkloadToken(tokenKey, publicURL, "agent-one", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	writeFile(t, filepath.Join(dir, "token"), token)

	grantsDir := filepath.Join(dir, "grants")

	err = os.Mkdir(grantsDir, 0o750)
	if err != nil {
		t.Fatal(err)
	}

	r, err := New(Config{
		ApproverURL: publicURL, CAFile: filepath.Join(dir, "ca.pem"), Workload: "agent-one",
		TokenFile: filepath.Join(dir, "token"), PublicKeyFile: filepath.Join(dir, "signing.pem.pub"),
		GrantsPath: filepath.Join(grantsDir, "grants.yaml"), FilterHealth: "/run/unused/health.sock",
		Listen: "127.0.0.1:65200",
	}, discard())
	if err != nil {
		t.Fatal(err)
	}

	r.applied = agentApplying(r.cfg.GrantsPath)

	go r.syncLoop(t.Context())

	local := httptest.NewServer(newLocalServer(r).Handler)
	t.Cleanup(local.Close)

	return &stack{relay: r, local: local, admin: admin, tokenKey: tokenKey}
}

// startApprover runs an approval service over TLS from keys it makes in dir,
// returning its URL, its admin API and the workload token key.
func startApprover(t *testing.T, dir string) (string, *httptest.Server, ed25519.PrivateKey) {
	t.Helper()

	server := httptest.NewUnstartedServer(nil)
	publicURL := "https://" + server.Listener.Addr().String()

	keyPair(t, filepath.Join(dir, "signing.pem"))
	tokenKey := keyPair(t, filepath.Join(dir, "token.pem"))
	writeFile(t, filepath.Join(dir, "approver.yaml"), "publicUrl: "+publicURL+"\n"+
		"signingKeyFile: "+dir+"/signing.pem\ntokenPublicKeyFile: "+dir+"/token.pem.pub\n"+
		"adminSocket: "+dir+"/admin.sock\nworkloads:\n  - name: agent-one\n    issuer: self\n    subject: agent-one\n")

	cfg, err := approver.LoadConfig(filepath.Join(dir, "approver.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	svc, err := approver.New(cfg, discard())
	if err != nil {
		t.Fatal(err)
	}

	server.Config.Handler = svc.Handler()
	server.StartTLS()
	t.Cleanup(server.Close)

	admin := httptest.NewServer(svc.AdminHandler())
	t.Cleanup(admin.Close)

	writeFile(t, filepath.Join(dir, "ca.pem"),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})))

	return publicURL, admin, tokenKey
}

func keyPair(t *testing.T, path string) ed25519.PrivateKey {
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

func writeFile(t *testing.T, path, contents string) {
	t.Helper()

	err := os.WriteFile(path, []byte(contents), 0o600)
	if err != nil {
		t.Fatal(err)
	}
}

func call(t *testing.T, method, url string, body any) (int, []byte) {
	t.Helper()

	var reader io.Reader

	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}

		reader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(t.Context(), method, url, reader)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	data, _ := io.ReadAll(resp.Body)

	return resp.StatusCode, data
}

func status(t *testing.T, data []byte) wire.RequestStatus {
	t.Helper()

	var st wire.RequestStatus

	err := json.Unmarshal(data, &st)
	if err != nil {
		t.Fatalf("decode %s: %v", data, err)
	}

	return st
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()

	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}

		time.Sleep(20 * time.Millisecond)
	}
}

// The whole path a workload sees: ask, a person approves, the grant is written
// for the agent and reported in force, then revoked and withdrawn.
func TestAnApprovedRequestReachesTheGrantsFileAndARevocationLeavesIt(t *testing.T) {
	t.Parallel()

	s := newStack(t)
	waitFor(t, "the first sync", s.synced)

	st := s.askAndApprove(t, "api.example.com")
	if st.Status != wire.StatusApproved || !st.InForce || st.Expires == nil {
		t.Fatalf("status after approval = %+v, want approved and in force", st)
	}

	grants, _, err := policy.ReadGrants(s.relay.cfg.GrantsPath)
	if err != nil || len(grants) != 1 || grants[0].Entry != "tcp/api.example.com:443" {
		t.Fatalf("grants file = %+v, %v", grants, err)
	}

	code, data := call(t, http.MethodPost, s.admin.URL+"/v1/admin/grants/"+st.GrantID+"/revoke", map[string]string{})
	if code != http.StatusOK {
		t.Fatalf("revoke = %d %s", code, data)
	}

	waitFor(t, "the revocation to reach the grants file", func() bool {
		grants, _, err := policy.ReadGrants(s.relay.cfg.GrantsPath)

		return err == nil && len(grants) == 0
	})
}

func (s *stack) synced() bool {
	_, _, synced := s.relay.state()

	return synced
}

// askAndApprove asks for host through the local API, approves it as an
// administrator while the workload waits, and returns what the workload saw.
func (s *stack) askAndApprove(t *testing.T, host string) wire.RequestStatus {
	t.Helper()

	code, data := call(t, http.MethodPost, s.local.URL+"/v1/requests",
		wire.Request{Host: host, Minutes: 5, Reason: "fetch release notes"})
	if code != http.StatusOK || status(t, data).Status != wire.StatusPending {
		t.Fatalf("local request = %d %s", code, data)
	}

	id := status(t, data).ID
	waiting := make(chan []byte, 1)

	go func() {
		_, body := call(t, http.MethodGet, s.local.URL+"/v1/requests/"+id+"?wait=20", nil)
		waiting <- body
	}()

	code, data = call(t, http.MethodPost, s.admin.URL+"/v1/admin/requests/"+id+"/approve", map[string]int{"minutes": 5})
	if code != http.StatusOK {
		t.Fatalf("approve = %d %s", code, data)
	}

	return status(t, <-waiting)
}

func TestTheLocalAPIRefusesBadRequestsWithoutAskingAnyone(t *testing.T) {
	t.Parallel()

	r := bareRelay(t)
	local := httptest.NewServer(newLocalServer(r).Handler)
	t.Cleanup(local.Close)

	for name, body := range map[string]any{
		"a wildcard":       wire.Request{Host: "*.example.com", Reason: "x"},
		"an IP":            wire.Request{Host: "192.0.2.1", Reason: "x"},
		"an unknown field": map[string]any{"host": "api.example.com", "reason": "x", "allow": "*"},
	} {
		if code, data := call(t, http.MethodPost, local.URL+"/v1/requests", body); code != http.StatusBadRequest {
			t.Errorf("%s: local request = %d %s, want 400", name, code, data)
		}
	}

	if code, _ := call(t, http.MethodGet, local.URL+"/v1/requests/..%2f..%2fadmin", nil); code != http.StatusNotFound {
		t.Errorf("a malformed request id = %d, want 404", code)
	}
}

func TestAGrantSetAnsweringAnEarlierFetchIsNeverWritten(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	trustedKey := keyPair(t, filepath.Join(dir, "signing.pem"))

	var issuer string

	// A correctly signed set, recorded from an earlier fetch and replayed.
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		replayed, _ := keys.SignGrantSet(trustedKey, wire.GrantSet{
			Issuer: issuer, Audience: "agent-one", IssuedAt: time.Now().Unix(),
			Expiry: time.Now().Add(time.Minute).Unix(), Version: 7, Nonce: "recorded-earlier-0123456789",
			Grants: []wire.Grant{{
				ID: "x", Host: "revoked.example.com", Port: 443, Protocol: "tcp", Expires: time.Now().Add(time.Minute),
			}},
		})
		_, _ = w.Write([]byte(replayed))
	}))
	t.Cleanup(server.Close)

	issuer = server.URL

	writeFile(t, filepath.Join(dir, "ca.pem"),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})))
	writeFile(t, filepath.Join(dir, "token"), "token")

	r, err := New(Config{
		ApproverURL: server.URL, CAFile: filepath.Join(dir, "ca.pem"), Workload: "agent-one",
		TokenFile: filepath.Join(dir, "token"), PublicKeyFile: filepath.Join(dir, "signing.pem.pub"),
		GrantsPath: filepath.Join(dir, "grants.yaml"), FilterHealth: "/run/unused/health.sock", Listen: "127.0.0.1:65200",
	}, discard())
	if err != nil {
		t.Fatal(err)
	}

	_, err = r.fetchGrantSet(t.Context(), "")
	if err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("fetchGrantSet = %v, want a refusal for answering another fetch", err)
	}
}

func TestGrantsAreNoLongerInForceOnceTheFilterReportsAnotherFile(t *testing.T) {
	t.Parallel()

	r := bareRelay(t)
	soon := time.Now().Add(5 * time.Minute).UTC().Truncate(time.Second)

	err := r.apply(t.Context(), wire.GrantSet{Expiry: soon.Unix(), Grants: []wire.Grant{
		{ID: "a", Host: "api.example.com", Port: 443, Protocol: "tcp", Expires: soon},
	}})
	if err != nil {
		t.Fatal(err)
	}

	inForce := func() bool {
		_, in, _ := r.state()

		return in
	}

	waitFor(t, "the grants file confirmed", inForce)

	// The agent restarts and rejects the file: its health socket reports none.
	r.applied = func(context.Context) (string, error) { return "", nil }
	go r.confirm(t.Context(), r.written)

	waitFor(t, "the grants no longer in force", func() bool { return !inForce() })
}

func TestAGrantSetSignedByAnotherKeyIsNeverWritten(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	trustedKey := keyPair(t, filepath.Join(dir, "signing.pem"))
	_ = trustedKey

	other, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}

	var issuer string

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forged, _ := keys.SignGrantSet(other, wire.GrantSet{
			Issuer: issuer, Audience: "agent-one", IssuedAt: time.Now().Unix(),
			Expiry: time.Now().Add(time.Minute).Unix(), Version: 99,
			Grants: []wire.Grant{{
				ID: "x", Host: "evil.example.com", Port: 443, Protocol: "tcp", Expires: time.Now().Add(time.Minute),
			}},
		})
		_, _ = w.Write([]byte(forged))
	}))
	t.Cleanup(server.Close)

	issuer = server.URL

	writeFile(t, filepath.Join(dir, "ca.pem"),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})))
	writeFile(t, filepath.Join(dir, "token"), "token")

	r, err := New(Config{
		ApproverURL: server.URL, CAFile: filepath.Join(dir, "ca.pem"), Workload: "agent-one",
		TokenFile: filepath.Join(dir, "token"), PublicKeyFile: filepath.Join(dir, "signing.pem.pub"),
		GrantsPath: filepath.Join(dir, "grants.yaml"), FilterHealth: "/run/unused/health.sock", Listen: "127.0.0.1:65200",
	}, discard())
	if err != nil {
		t.Fatal(err)
	}

	_, err = r.fetchGrantSet(t.Context(), "")
	if err == nil {
		t.Fatal("the relay accepted a grant set signed by a key it does not trust")
	}

	_, err = os.Stat(r.cfg.GrantsPath)
	if err == nil {
		t.Error("a grants file was written from a forged set")
	}
}

// relayFor makes a relay for agent-one against an approval service played by handler.
func relayFor(t *testing.T, handler http.Handler) *Relay {
	t.Helper()

	dir := t.TempDir()
	keyPair(t, filepath.Join(dir, "signing.pem"))
	writeFile(t, filepath.Join(dir, "token"), "made-up-token")

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	r, err := New(Config{
		ApproverURL: server.URL, Workload: "agent-one",
		TokenFile: filepath.Join(dir, "token"), PublicKeyFile: filepath.Join(dir, "signing.pem.pub"),
		GrantsPath: filepath.Join(dir, "grants.yaml"), FilterHealth: "/run/unused/health.sock", Listen: "127.0.0.1:65200",
	}, discard())
	if err != nil {
		t.Fatal(err)
	}

	return r
}

// A relay that lost touch may have withdrawn its grants, or face a service that
// restarted: waiting for a change would leave them out for the whole poll.
func TestTheFirstSyncAfterAFailureDoesNotWaitForAChange(t *testing.T) {
	t.Parallel()

	key, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}

	var issuer string

	fetches := make(chan string, 16)
	r := relayFor(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		after := req.URL.Query().Get("after")
		fetches <- after

		if after != "" {
			w.WriteHeader(http.StatusBadGateway)

			return
		}

		set, _ := keys.SignGrantSet(key, wire.GrantSet{
			Issuer: issuer, Audience: "agent-one", IssuedAt: time.Now().Unix(),
			Expiry: time.Now().Add(time.Minute).Unix(), Version: 7, Nonce: req.URL.Query().Get("nonce"),
		})
		_, _ = w.Write([]byte(set))
	}))
	issuer = r.issuer
	pub, _ := key.Public().(ed25519.PublicKey)
	r.trusted = []ed25519.PublicKey{pub}
	r.applied = agentApplying(r.cfg.GrantsPath)

	go r.syncLoop(t.Context())

	got := []string{<-fetches, <-fetches, <-fetches}
	if !slices.Equal(got, []string{"", "7", ""}) {
		t.Errorf("fetches waited for changes after %q, want none waited for after the failure", got)
	}
}

func TestARedirectingApprovalServiceIsReportedAsUnreachable(t *testing.T) {
	t.Parallel()

	r := relayFor(t, http.RedirectHandler("https://login.example.test/", http.StatusFound))
	local := httptest.NewServer(newLocalServer(r).Handler)
	t.Cleanup(local.Close)

	code, data := call(t, http.MethodPost, local.URL+"/v1/requests", wire.Request{Host: "api.example.com", Reason: "x"})
	if code != http.StatusBadGateway {
		t.Errorf("a request answered with a redirect = %d %s, want 502", code, data)
	}
}
