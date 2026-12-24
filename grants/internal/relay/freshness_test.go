//nolint:testpackage // drives the relay's grants file deadline and its confirmation
package relay

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/agent/policy"
	"github.com/g0lab/g0efilter/grants/internal/wire"
)

var errFilterGone = errors.New("connection refused")

func freshSet(expiry, grantExpires time.Time) wire.GrantSet {
	return wire.GrantSet{Version: 1, Expiry: expiry.Unix(), Grants: []wire.Grant{
		{ID: "a", Host: "api.example.com", Port: 443, Protocol: "tcp", Expires: grantExpires},
	}}
}

// A relay that crashes, or restarts while the approval service is away, rewrites
// nothing, so the file itself must stop the grants when their set expires.
func TestTheGrantsFileStopsItsGrantsWhenTheSetExpiresWhateverBecomesOfTheRelay(t *testing.T) {
	t.Parallel()

	r := bareRelay(t)
	now := time.Now().Truncate(time.Second)
	expiry := now.Add(5 * time.Minute)

	err := r.apply(t.Context(), freshSet(expiry, now.Add(30*time.Minute)))
	if err != nil {
		t.Fatal(err)
	}

	restarted := bareRelay(t)
	restarted.cfg.GrantsPath = r.cfg.GrantsPath
	restarted.withdrawIfStale(t.Context())

	grants, _, err := policy.ReadGrants(r.cfg.GrantsPath)
	if err != nil || len(grants) != 1 {
		t.Fatalf("grants file = %+v, %v; want the one grant", grants, err)
	}

	if !grants[0].Lapses().Equal(expiry) || !grants[0].Expires.Equal(now.Add(30*time.Minute)) {
		t.Errorf("grant lapses %v, expires %v; want a lapse at the set's expiry %v and its own expiry kept",
			grants[0].Lapses(), grants[0].Expires, expiry)
	}
}

// Every sync brings a set with a later expiry; rewriting the file for each would
// reload the filter every few seconds.
func TestTheRelayRewritesValidUntilOnlyOnceHalfTheSetsLifeHasPassed(t *testing.T) {
	t.Parallel()

	r := bareRelay(t)
	start := time.Now().Truncate(time.Second)
	grantExpires := start.Add(30 * time.Minute)

	sync := func(after time.Duration) {
		t.Helper()

		at := start.Add(after)
		r.now = func() time.Time { return at }

		err := r.apply(t.Context(), freshSet(at.Add(5*time.Minute), grantExpires))
		if err != nil {
			t.Fatal(err)
		}
	}

	sync(0)

	first := r.written

	sync(30 * time.Second)

	if r.written != first {
		t.Error("the file was rewritten while its validUntil had most of the set's life left")
	}

	sync(3 * time.Minute)

	grants, _, err := policy.ReadGrants(r.cfg.GrantsPath)
	if r.written == first || err != nil || len(grants) != 1 || !grants[0].Until.Equal(start.Add(8*time.Minute)) {
		t.Errorf("grants file = %+v, %v; want validUntil moved to the latest set's expiry", grants, err)
	}
}

// The empty file is always the same bytes, which the filter's watcher relies on.
func TestAGrantsFileWithNoGrantsCarriesNoValidUntil(t *testing.T) {
	t.Parallel()

	r := bareRelay(t)

	err := r.apply(t.Context(), wire.GrantSet{Version: 1, Expiry: time.Now().Add(5 * time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(r.cfg.GrantsPath)
	if err != nil || strings.Contains(string(data), "validUntil") {
		t.Errorf("grants file = %q, %v; want no validUntil", data, err)
	}
}

func TestAFilterThatStopsAnsweringNoLongerConfirmsTheGrants(t *testing.T) {
	t.Parallel()

	r := bareRelay(t)
	now := time.Now()

	err := r.apply(t.Context(), freshSet(now.Add(5*time.Minute), now.Add(30*time.Minute)))
	if err != nil {
		t.Fatal(err)
	}

	inForce := func() bool {
		_, in, _ := r.state()

		return in
	}

	waitFor(t, "the grants file confirmed", inForce)

	r.mu.Lock()
	r.applied = func(context.Context) (string, error) { return "", errFilterGone }
	r.mu.Unlock()
	r.recheckOnce(t.Context())

	if inForce() {
		t.Error("the grants are still reported in force after the filter stopped answering")
	}
}

type healthFixture struct {
	Ready      bool   `json:"ready"`
	GrantsHash string `json:"grantsHash"`
	Reason     string `json:"reason,omitempty"`
}

func serveHealth(t *testing.T, snapshot healthFixture) string {
	t.Helper()

	socket := filepath.Join(t.TempDir(), "health.sock")

	var lc net.ListenConfig

	ln, err := lc.Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}

			err = json.NewEncoder(conn).Encode(snapshot)
			_ = conn.Close()

			if err != nil {
				return
			}
		}
	}()

	return socket
}

// g0efilter reports not ready while the policy mounted for it is not the one it
// enforces; a grant it reports then is not confirmed.
func TestOnlyAReadyFilterConfirmsAGrantsFile(t *testing.T) {
	t.Parallel()

	hash, err := readFilterGrantsHash(t.Context(), serveHealth(t, healthFixture{Ready: true, GrantsHash: "abc"}))
	if err != nil || hash != "abc" {
		t.Errorf("ready filter: hash %q, %v; want abc", hash, err)
	}

	hash, err = readFilterGrantsHash(t.Context(), serveHealth(t, healthFixture{
		Ready: false, GrantsHash: "abc", Reason: "the mounted policy was rejected",
	}))
	if !errors.Is(err, errFilterNotReady) || hash != "" {
		t.Errorf("filter not ready: hash %q, %v; want errFilterNotReady", hash, err)
	}
}

// A relay on a developer's loopback is reachable from their browser, so a page
// on any site could otherwise post grant requests to it.
func TestTheLocalAPIRefusesCrossSiteBrowserRequests(t *testing.T) {
	t.Parallel()

	local := httptest.NewServer(newLocalServer(bareRelay(t)).Handler)
	t.Cleanup(local.Close)

	post := func(header http.Header) int {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, local.URL+"/v1/requests",
			strings.NewReader(`{"host":"*.example.com","reason":"x"}`))
		if err != nil {
			t.Fatal(err)
		}

		maps.Copy(req.Header, header)

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}

		_ = resp.Body.Close()

		return resp.StatusCode
	}

	if code := post(http.Header{"Sec-Fetch-Site": {"cross-site"}, "Origin": {"https://attacker.example"}}); code !=
		http.StatusForbidden {
		t.Errorf("cross-site browser request = %d, want 403", code)
	}

	if code := post(http.Header{"Origin": {"https://attacker.example"}}); code != http.StatusForbidden {
		t.Errorf("cross-origin request without fetch metadata = %d, want 403", code)
	}

	if code := post(nil); code != http.StatusBadRequest {
		t.Errorf("request with no Origin, as the CLI sends = %d, want 400 from the handler", code)
	}
}

// Between g0efilter dropping the grants at validUntil and the relay's next failed
// sync withdrawing them, the workload must not be told they still work.
func TestGrantsPastTheirValidUntilAreNotReportedInForce(t *testing.T) {
	t.Parallel()

	r := bareRelay(t)
	now := time.Now()

	err := r.apply(t.Context(), freshSet(now.Add(5*time.Minute), now.Add(30*time.Minute)))
	if err != nil {
		t.Fatal(err)
	}

	inForce := func() bool {
		_, in, _ := r.state()

		return in
	}

	waitFor(t, "the grants file confirmed", inForce)

	r.mu.Lock()
	r.now = func() time.Time { return now.Add(6 * time.Minute) }
	r.mu.Unlock()

	if inForce() {
		t.Error("grants past their validUntil are still reported in force")
	}
}

// g0efilter drops a grant at its expiry, seconds before the approval service's
// next set leaves it out.
func TestALapsedGrantIsNotReportedInForceBeforeTheNextSync(t *testing.T) {
	t.Parallel()

	r := bareRelay(t)
	now := time.Now()

	err := r.apply(t.Context(), freshSet(now.Add(5*time.Minute), now.Add(time.Minute)))
	if err != nil {
		t.Fatal(err)
	}

	waitFor(t, "the grant in force", func() bool { return r.grantInForce("a") })

	r.mu.Lock()
	r.now = func() time.Time { return now.Add(2 * time.Minute) }
	r.mu.Unlock()

	if r.grantInForce("a") {
		t.Error("a grant past its expiry is still reported in force")
	}
}

// Two approvals moments apart replace the file before the filter reads the first.
func TestConfirmingAReplacedGrantsFileStopsAtOnce(t *testing.T) {
	t.Parallel()

	r := bareRelay(t)
	r.written = "newer"
	r.applied = func(context.Context) (string, error) { return "newer", nil }

	done := make(chan struct{})

	go func() {
		r.confirm(t.Context(), "older")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(confirmTimeout / 3):
		t.Error("still waiting for the filter to apply a file that was replaced")
	}
}
