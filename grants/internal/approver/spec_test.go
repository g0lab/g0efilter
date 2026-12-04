package approver_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

// specOperations lists each method and path a spec documents, with path
// parameters filled in.
func specOperations(t *testing.T, path string) [][2]string {
	t.Helper()

	data, err := os.ReadFile(path) //nolint:gosec // a spec in this repository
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

	fill := strings.NewReplacer("{id}", "0123456789abcdef0123456789abcdef", "{name}", "agent-one")

	var ops [][2]string

	for p, methods := range spec.Paths {
		for m := range methods {
			ops = append(ops, [2]string{strings.ToUpper(m), fill.Replace(p)})
		}
	}

	return ops
}

// The spec is what integrators build against, so every operation it documents
// must be routed; the mux answers an unrouted one with a plain-text 404 or a 405.
func TestEveryDocumentedApproverOperationIsServed(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	handler := f.svc.Handler()

	for _, op := range specOperations(t, "../../api/approver.openapi.yaml") {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), op[0], op[1], strings.NewReader("{}")))

		unrouted := rec.Code == http.StatusMethodNotAllowed ||
			rec.Code == http.StatusNotFound && strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain")
		if unrouted {
			t.Errorf("%s %s is documented but not served (%d)", op[0], op[1], rec.Code)
		}
	}
}
