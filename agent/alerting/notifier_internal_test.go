package alerting

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The notifier must dial with the SO_MARK bypass or its own requests get
// filtered when the notification server isn't allowlisted (issue #110).
func TestNotifierUsesMarkedDialer(t *testing.T) {
	t.Setenv("NOTIFICATION_URLS", "gotify://notify.example.com/Aaa.bbb.ccc.ddd")

	n := NewNotifier()
	if n == nil {
		t.Fatal("NewNotifier returned nil with host and key set")
	}

	t.Cleanup(n.Close)

	tr, ok := n.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport type %T", n.client.Transport)
	}

	if tr.DialContext == nil {
		t.Error("notifier transport must use the marked dialer")
	}
}

func notifierFor(t *testing.T, handler http.HandlerFunc) *Notifier {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	t.Setenv("NOTIFICATION_URLS", "gotify://"+strings.TrimPrefix(server.URL, "http://")+
		"/Aaa.bbb.ccc.ddd?disabletls=yes&useheader=yes")

	n := NewNotifier()
	if n == nil {
		t.Fatal("NewNotifier returned nil")
	}

	t.Cleanup(n.Close)

	return n
}

// The notifier's dialer bypasses the filter, so it must never follow a redirect.
//
//nolint:paralleltest // uses t.Setenv
func TestNotifierDoesNotFollowRedirects(t *testing.T) {
	var elsewhere atomic.Int32

	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		elsewhere.Add(1)
	}))
	t.Cleanup(other.Close)

	n := notifierFor(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/message", http.StatusTemporaryRedirect)
	})

	err := n.sender.send(t.Context(), "title", "message")
	if err == nil {
		t.Error("send succeeded through a redirect")
	}

	if got := elsewhere.Load(); got != 0 {
		t.Errorf("the redirect target received %d requests", got)
	}
}

// A burst against a stalled service holds the workers' requests and a bounded queue.
//
//nolint:paralleltest // uses t.Setenv
func TestNotifierBoundsWorkUnderABurst(t *testing.T) {
	var inFlight, peak, received atomic.Int32

	release := make(chan struct{})

	n := notifierFor(t, func(w http.ResponseWriter, _ *http.Request) {
		now := inFlight.Add(1)
		defer inFlight.Add(-1)

		for {
			old := peak.Load()
			if now <= old || peak.CompareAndSwap(old, now) {
				break
			}
		}

		<-release
		received.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})

	const burst = notifyWorkers + notifyQueueSize + 100

	for i := range burst {
		n.NotifyBlock(context.Background(), BlockedConnectionInfo{
			SourceIP:        "192.0.2." + strconv.Itoa(i%250),
			SourcePort:      strconv.Itoa(40000 + i),
			DestinationIP:   "198.51.100.7",
			DestinationPort: strconv.Itoa(1000 + i),
			Component:       "tcp",
			Reason:          "test",
		})
	}

	waitFor(t, func() bool { return inFlight.Load() == notifyWorkers })
	close(release)
	waitFor(t, func() bool { return len(n.queue) == 0 && inFlight.Load() == 0 })

	if got := peak.Load(); got > notifyWorkers {
		t.Errorf("%d requests were open at once, want at most %d", got, notifyWorkers)
	}

	if got := received.Load(); got > notifyWorkers+notifyQueueSize {
		t.Errorf("sent %d alerts, want at most the %d the workers and queue hold", got, notifyWorkers+notifyQueueSize)
	}
}

func waitFor(t *testing.T, done func() bool) {
	t.Helper()

	deadline := time.Now().Add(10 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 10s")
		}

		time.Sleep(10 * time.Millisecond)
	}
}

// A scan blocks thousands of distinct targets, each a table entry, so the table is
// bounded and swept once a period; a target within its backoff stays quiet.
func TestTheBackoffTableIsBoundedAndSweptOncePerPeriod(t *testing.T) {
	t.Parallel()

	n := &Notifier{recentAlerts: map[string]time.Time{}, backoffPeriod: time.Minute}
	block := func(i int) BlockedConnectionInfo {
		return BlockedConnectionInfo{SourceIP: "192.0.2.1", Destination: strconv.Itoa(i) + ".example.com", Component: "dns"}
	}

	if !n.shouldSendAlert(block(0)) || n.shouldSendAlert(block(0)) {
		t.Fatal("a repeat within the backoff was not held back")
	}

	n.recentAlerts["lapsed"] = time.Now().Add(-2 * n.backoffPeriod)

	for i := 1; i < maxRecentAlerts+100; i++ {
		if !n.shouldSendAlert(block(i)) {
			t.Fatalf("new target %d was held back", i)
		}

		if i == 1 && len(n.recentAlerts) != 3 {
			t.Fatal("the table was swept again within one period")
		}
	}

	if len(n.recentAlerts) != maxRecentAlerts {
		t.Errorf("the table holds %d entries, want at most %d", len(n.recentAlerts), maxRecentAlerts)
	}

	n.recentAlerts["lapsed"] = time.Now().Add(-2 * n.backoffPeriod)
	n.lastPrune = time.Now().Add(-2 * n.backoffPeriod)
	n.shouldSendAlert(block(maxRecentAlerts + 100))

	if _, kept := n.recentAlerts["lapsed"]; kept {
		t.Error("an alert past its backoff was kept")
	}
}
