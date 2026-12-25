package client_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/client"
	"github.com/g0lab/g0efilter/grants/internal/wire"
)

func reply(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()

	err := json.NewEncoder(w).Encode(v)
	if err != nil {
		t.Errorf("encode reply: %v", err)
	}
}

// An approval is not settled until the filter applies it, so a caller never
// connects before the grant is in force.
func TestAwaitWaitsForAnApprovalToBeInForce(t *testing.T) {
	t.Parallel()

	var polls atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := wire.RequestStatus{ID: "r1", Status: wire.StatusPending}

		switch polls.Add(1) {
		case 1:
		case 2:
			st.Status = wire.StatusApproved
		default:
			st.Status, st.InForce = wire.StatusApproved, true
		}

		if r.URL.Query().Get("wait") == "" {
			t.Errorf("poll %d sent no wait; long polls keep the relay from being hammered", polls.Load())
		}

		reply(t, w, st)
	}))
	defer server.Close()

	c, err := client.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}

	st, err := c.Await(t.Context(), "r1", 30*time.Second)
	if err != nil || !st.InForce || polls.Load() != 3 {
		t.Errorf("Await = %+v, %v after %d polls; want in force after 3", st, err, polls.Load())
	}
}

func TestAwaitStopsAtADenial(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reply(t, w, wire.RequestStatus{ID: "r1", Status: wire.StatusDenied})
	}))
	defer server.Close()

	c, _ := client.New(server.URL)

	st, err := c.Await(t.Context(), "r1", 30*time.Second)
	if err != nil || st.Status != wire.StatusDenied {
		t.Errorf("Await = %+v, %v; want the denial", st, err)
	}
}

func TestARelayErrorCarriesItsMessage(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		reply(t, w, wire.Error{Error: "too many requests"})
	}))
	defer server.Close()

	c, _ := client.New(server.URL)

	_, err := c.Request(t.Context(), wire.Request{Host: "api.example.com", Reason: "x"})

	var api *client.APIError
	if !errors.As(err, &api) || api.Code != http.StatusTooManyRequests || api.Message != "too many requests" {
		t.Errorf("Request error = %v, want the relay's 429 and message", err)
	}
}

func TestOnlyPlainHTTPOrUnixAddressesAreAccepted(t *testing.T) {
	t.Parallel()

	for addr, ok := range map[string]bool{
		"http://127.0.0.1:65200": true,
		"unix:/run/relay.sock":   true,
		"https://relay.example":  false,
		"127.0.0.1:65200":        false,
	} {
		_, err := client.New(addr)
		if (err == nil) != ok {
			t.Errorf("New(%q) = %v, want ok=%v", addr, err, ok)
		}
	}
}

func TestAwaitStopsAtAGrantThatHasLapsed(t *testing.T) {
	t.Parallel()

	var polls atomic.Int32

	lapsed := time.Now().Add(-time.Minute)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		polls.Add(1)
		reply(t, w, wire.RequestStatus{ID: "r1", Status: wire.StatusApproved, Expires: &lapsed})
	}))
	defer server.Close()

	c, _ := client.New(server.URL)

	_, err := c.Await(t.Context(), "r1", 2*time.Second)
	if err != nil || polls.Load() != 1 {
		t.Errorf("Await polled %d times (%v), want once: a lapsed grant never comes into force", polls.Load(), err)
	}
}

// A request says where a workload wants to go, so it never leaves for another address.
func TestARedirectFromTheRelayIsAnErrorNotFollowed(t *testing.T) {
	t.Parallel()

	var elsewhere atomic.Int32

	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()

	relay := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer relay.Close()

	c, err := client.New(relay.URL)
	if err != nil {
		t.Fatal(err)
	}

	_, err = c.Request(t.Context(), wire.Request{Host: "api.example.com", Reason: "x"})

	var refused *client.APIError
	if !errors.As(err, &refused) || refused.Code != http.StatusTemporaryRedirect || elsewhere.Load() != 0 {
		t.Errorf("Request = %v after %d requests elsewhere, want a 307 error and none", err, elsewhere.Load())
	}
}
