package render_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/g0lab/g0efilter/agent/policy"
	"github.com/g0lab/g0efilter/controller/api/v1alpha1"
	"github.com/g0lab/g0efilter/controller/internal/render"
)

func runtimeBlock(t *testing.T, document string) map[string]any {
	t.Helper()

	_, encoded, found := strings.Cut(document, "\nruntime: ")
	if !found {
		t.Fatalf("document carries no runtime block:\n%s", document)
	}

	var block map[string]any

	err := json.Unmarshal([]byte(strings.TrimSpace(encoded)), &block)
	if err != nil {
		t.Fatalf("parse the runtime block %q: %v", encoded, err)
	}

	return block
}

func documentFor(t *testing.T, rendered render.Policy, spec v1alpha1.SidecarSpec) string {
	t.Helper()

	document, err := rendered.DocumentFor(spec)
	if err != nil {
		t.Fatalf("DocumentFor() = %v", err)
	}

	return document
}

// Rules and their settings must arrive in one file, or new rules run under the old settings.
func TestDocumentForKeepsTheRulesAndTheRuntimeSettingsTogether(t *testing.T) {
	t.Parallel()

	rendered, err := render.Rules([]v1alpha1.EgressRule{
		{To: []v1alpha1.EgressPeer{{DomainNames: []string{"api.example.com"}}}},
	})
	if err != nil {
		t.Fatalf("Rules() = %v", err)
	}

	document := documentFor(t, rendered, v1alpha1.SidecarSpec{Mode: "dns-strict"})

	if !strings.Contains(document, "api.example.com") {
		t.Errorf("document lost its rules:\n%s", document)
	}

	if got := runtimeBlock(t, document)["mode"]; got != "dns-strict" {
		t.Errorf("runtime mode = %v, want dns-strict", got)
	}
}

// The agent reads what the controller really renders, so the two cannot drift apart
// the way a copy of the document kept in the agent's tests could.
func TestTheAgentReadsEveryReloadableSettingTheControllerRenders(t *testing.T) {
	t.Parallel()

	rendered, err := render.Rules([]v1alpha1.EgressRule{{To: []v1alpha1.EgressPeer{{
		DomainNames: []string{"api.example.com"}, Networks: []string{"10.0.0.0/8"},
	}}}})
	if err != nil {
		t.Fatalf("Rules() = %v", err)
	}

	spec := v1alpha1.SidecarSpec{
		Mode:        "dns-strict",
		Enforcement: "audit",
		DNS: v1alpha1.DNSSpec{
			Upstreams: []string{"10.96.0.10:53"},
			Hardening: new(bool),
			RateQPS:   new(int32(25)),
			RateBurst: new(int32(50)),
		},
	}

	file := filepath.Join(t.TempDir(), "policy.yaml")

	err = os.WriteFile(file, []byte(documentFor(t, rendered, spec)), 0o600)
	if err != nil {
		t.Fatalf("write policy: %v", err)
	}

	loaded, err := policy.ReadFile(file)
	if err != nil || loaded.Runtime == nil {
		t.Fatalf("the agent read no runtime block: %v", err)
	}

	got := *loaded.Runtime
	hardening := got.DNSHardening
	got.DNSHardening = nil

	want := policy.Runtime{
		Mode: "dns-strict", Enforcement: "audit", DNSUpstreams: []string{"10.96.0.10:53"},
		DNSRateQPS: 25, DNSRateBurst: 50,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the agent read runtime\n%+v\nwant\n%+v", got, want)
	}

	if hardening == nil || *hardening {
		t.Error("dnsHardening did not reach the agent as an explicit false")
	}

	if !slices.Equal(loaded.AllowIPs, rendered.Networks) || !slices.Equal(loaded.AllowDomains, rendered.Domains) {
		t.Errorf("the agent read ips %v and domains %v, rendered %v and %v",
			loaded.AllowIPs, loaded.AllowDomains, rendered.Networks, rendered.Domains)
	}
}

// An unchanged spec must not rewrite the ConfigMap, or every pod reloads on every reconcile.
func TestDocumentForIsDeterministic(t *testing.T) {
	t.Parallel()

	spec := v1alpha1.SidecarSpec{
		Mode: "dns-strict",
		DNS:  v1alpha1.DNSSpec{Upstreams: []string{"10.96.0.10:53", "10.96.0.11:53"}},
	}

	rendered, err := render.Rules([]v1alpha1.EgressRule{
		{To: []v1alpha1.EgressPeer{{DomainNames: []string{"b.example.com", "a.example.com"}}}},
	})
	if err != nil {
		t.Fatalf("Rules() = %v", err)
	}

	first := documentFor(t, rendered, spec)

	second := documentFor(t, rendered, spec)
	if first != second {
		t.Errorf("DocumentFor is not deterministic:\n%s\n%s", first, second)
	}
}

func TestDocumentForStillRendersAnEmptyPolicy(t *testing.T) {
	t.Parallel()

	document := documentFor(t, render.Policy{}, v1alpha1.SidecarSpec{})

	for _, want := range []string{"ips: []", "domains: []", "runtime: "} {
		if !strings.Contains(document, want) {
			t.Errorf("empty document is missing %q:\n%s", want, document)
		}
	}
}

// The runtime block is appended after the allowlist, so the document must stay valid YAML.
func TestDocumentForEndsWithANewline(t *testing.T) {
	t.Parallel()

	document := documentFor(t, render.Policy{}, v1alpha1.SidecarSpec{})
	if !strings.HasSuffix(document, "\n") {
		t.Errorf("document does not end with a newline: %q", document)
	}
}
