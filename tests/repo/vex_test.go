package repo_test

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

const (
	vexDigest   = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	notPresent  = "vulnerable_code_not_present"
	notExecuted = "vulnerable_code_not_in_execute_path"
)

type vexComponent struct {
	ID string `json:"@id"`
}

type vexStatement struct {
	Vulnerability vexComponent `json:"vulnerability"`
	Status        string       `json:"status"`
	Justification string       `json:"justification,omitempty"`
	Products      []struct {
		ID            string         `json:"@id"`
		Subcomponents []vexComponent `json:"subcomponents"`
	} `json:"products"`
}

// govulncheckStatement is one statement as govulncheck writes it, for one module.
func govulncheckStatement(vuln, status, justification string, subcomponents ...string) map[string]any {
	subs := make([]map[string]string, 0, len(subcomponents))
	for _, s := range subcomponents {
		subs = append(subs, map[string]string{"@id": s})
	}

	statement := map[string]any{
		"vulnerability": map[string]string{"@id": "https://pkg.go.dev/vuln/" + vuln, "name": vuln},
		"products":      []map[string]any{{"@id": "Unknown Product", "subcomponents": subs}},
		"status":        status,
	}
	if justification != "" {
		statement["justification"] = justification
	}

	return statement
}

// mergeVEX runs scripts/vex.jq as scripts/vex.sh does, one document per module.
func mergeVEX(t *testing.T, modules ...[]map[string]any) map[string]vexStatement {
	t.Helper()

	jq, err := exec.LookPath("jq")
	if err != nil {
		t.Fatal("jq is required: scripts/vex.sh runs it to write each release's VEX document")
	}

	var in bytes.Buffer

	for _, statements := range modules {
		doc, err := json.Marshal(map[string]any{"@id": "govulncheck/vex:x", "statements": statements})
		if err != nil {
			t.Fatal(err)
		}

		in.Write(doc)
	}

	args := []string{
		"-s", "--arg", "digest", vexDigest, "-f", filepath.Join("..", "..", "scripts", "vex.jq"),
		"--args", "docker.io/example/g0efilter", "ghcr.io/example/g0efilter",
	}
	cmd := exec.CommandContext(t.Context(), jq, args...) //nolint:gosec // jq from PATH with fixed arguments
	cmd.Stdin = &in

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("jq: %v", err)
	}

	var doc struct {
		Author     string         `json:"author"`
		Statements []vexStatement `json:"statements"`
	}

	err = json.Unmarshal(out, &doc)
	if err != nil {
		t.Fatalf("decode %s: %v", out, err)
	}

	if doc.Author != "g0lab" {
		t.Errorf("author = %q, want g0lab", doc.Author)
	}

	merged := make(map[string]vexStatement, len(doc.Statements))
	for _, s := range doc.Statements {
		merged[filepath.Base(s.Vulnerability.ID)] = s
	}

	return merged
}

func subcomponentIDs(s vexStatement) []string {
	ids := make([]string, 0, len(s.Products[0].Subcomponents))
	for _, c := range s.Products[0].Subcomponents {
		ids = append(ids, c.ID)
	}

	slices.Sort(ids)

	return ids
}

// The agent image ships two binaries: a vulnerability either can reach must not be
// suppressed because the other cannot.
func TestTheImageVEXIsNotAffectedOnlyWhereNoBinaryIsAffected(t *testing.T) {
	t.Parallel()

	agent := []map[string]any{
		govulncheckStatement("GO-1", "not_affected", notPresent, "pkg:golang/example.com/a@v1.0.0"),
		govulncheckStatement("GO-2", "not_affected", notPresent, "pkg:golang/example.com/b@v1.0.0"),
		govulncheckStatement("GO-3", "not_affected", notPresent, "pkg:golang/example.com/c@v1.0.0"),
	}
	grants := []map[string]any{
		govulncheckStatement("GO-1", "affected", "", "pkg:golang/example.com/a@v1.1.0"),
		govulncheckStatement("GO-2", "not_affected", notExecuted, "pkg:golang/example.com/b@v1.0.0"),
		govulncheckStatement("GO-4", "affected", "", "pkg:golang/example.com/d@v1.0.0"),
	}

	merged := mergeVEX(t, agent, grants)

	for vuln, want := range map[string]struct {
		status, justification string
		subcomponents         []string
	}{
		"GO-1": {"affected", "", []string{"pkg:golang/example.com/a@v1.0.0", "pkg:golang/example.com/a@v1.1.0"}},
		"GO-2": {"not_affected", notExecuted, []string{"pkg:golang/example.com/b@v1.0.0"}},
		"GO-3": {"not_affected", notPresent, []string{"pkg:golang/example.com/c@v1.0.0"}},
		"GO-4": {"affected", "", []string{"pkg:golang/example.com/d@v1.0.0"}},
	} {
		got, ok := merged[vuln]
		if !ok {
			t.Errorf("%s: no statement", vuln)

			continue
		}

		if got.Status != want.status || got.Justification != want.justification {
			t.Errorf("%s: %s (%s), want %s (%s)", vuln, got.Status, got.Justification, want.status, want.justification)
		}

		if ids := subcomponentIDs(got); !slices.Equal(ids, want.subcomponents) {
			t.Errorf("%s: subcomponents %v, want %v", vuln, ids, want.subcomponents)
		}
	}

	if len(merged) != 4 {
		t.Errorf("%d statements, want one per vulnerability: %v", len(merged), merged)
	}
}

// govulncheck writes these forms; Grype and Trivy each match only some of them.
func TestTheImageVEXNamesEachGoPackageAsEveryScannerDoes(t *testing.T) {
	t.Parallel()

	merged := mergeVEX(t, []map[string]any{
		govulncheckStatement("GO-1", "not_affected", notExecuted, "pkg:golang/stdlib@v1.27.1"),
		govulncheckStatement("GO-2", "not_affected", notExecuted, "pkg:golang/golang.org%2Fx%2Fnet@v0.59.0"),
	})

	for vuln, want := range map[string][]string{
		"GO-1": {"pkg:golang/stdlib@1.27.1", "pkg:golang/stdlib@v1.27.1"},
		"GO-2": {"pkg:golang/golang.org%2Fx%2Fnet@v0.59.0", "pkg:golang/golang.org/x/net@v0.59.0"},
	} {
		if ids := subcomponentIDs(merged[vuln]); !slices.Equal(ids, want) {
			t.Errorf("%s: subcomponents %v, want %v", vuln, ids, want)
		}
	}
}

func TestTheImageVEXNamesTheImageInEveryRepository(t *testing.T) {
	t.Parallel()

	merged := mergeVEX(t, []map[string]any{
		govulncheckStatement("GO-1", "affected", "", "pkg:golang/example.com/a@v1.0.0"),
	})

	products := make([]string, 0, len(merged["GO-1"].Products))
	for _, p := range merged["GO-1"].Products {
		products = append(products, p.ID)
	}

	escaped := "sha256%3A0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	want := []string{
		"pkg:oci/g0efilter@" + escaped + "?repository_url=docker.io/example/g0efilter",
		"pkg:oci/g0efilter@" + escaped + "?repository_url=ghcr.io/example/g0efilter",
	}

	if !slices.Equal(products, want) {
		t.Errorf("products = %v, want %v", products, want)
	}
}
