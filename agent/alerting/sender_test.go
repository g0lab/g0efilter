package alerting_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/g0lab/g0efilter/agent/alerting"
)

func TestASenderDeliversTheMessageToEveryService(t *testing.T) {
	t.Parallel()

	bodies := make(chan string, 2)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies <- string(body)

		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	sender, err := alerting.NewSender("generic+http://"+host+"/one generic+http://"+host+"/two", server.Client())
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}

	err = sender.Send(t.Context(), "Grant request", "agent asks for api.example.com")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}

	for range 2 {
		if body := <-bodies; !strings.Contains(body, "api.example.com") {
			t.Errorf("a service received %q, want the message", body)
		}
	}

	if strings.Contains(sender.Targets(), "/one") {
		t.Errorf("Targets() = %q; paths can hold tokens and must be redacted", sender.Targets())
	}
}

func TestASenderNeedsAtLeastOneUsableService(t *testing.T) {
	t.Parallel()

	for _, urls := range []string{"", "nosuchservice://x", "  "} {
		_, err := alerting.NewSender(urls, nil)
		if err == nil {
			t.Errorf("NewSender(%q) succeeded with nothing to send to", urls)
		}
	}
}
