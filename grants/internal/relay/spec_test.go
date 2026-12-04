//nolint:testpackage // serves the relay's unexported local handler
package relay

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

func TestEveryDocumentedRelayOperationIsServed(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../../api/relay.openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}

	var spec struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}

	err = yaml.Unmarshal(data, &spec)
	if err != nil {
		t.Fatal(err)
	}

	handler := newLocalServer(bareRelay(t)).Handler
	fill := strings.NewReplacer("{id}", "0123456789abcdef0123456789abcdef")

	for p, methods := range spec.Paths {
		for m := range methods {
			method, path := strings.ToUpper(m), fill.Replace(p)

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader("{}")))

			unrouted := rec.Code == http.StatusMethodNotAllowed ||
				rec.Code == http.StatusNotFound && strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain")
			if unrouted {
				t.Errorf("%s %s is documented but not served (%d)", method, path, rec.Code)
			}
		}
	}
}
