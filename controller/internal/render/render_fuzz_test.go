package render_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/g0lab/g0efilter/agent/policy"
	"github.com/g0lab/g0efilter/controller/api/v1alpha1"
	"github.com/g0lab/g0efilter/controller/internal/render"
)

// Every selected pod loads the rendered document with the agent's own loader, which
// must accept it and read exactly the destinations and ports the rule named.
func FuzzTheAgentLoadsExactlyWhatTheControllerRenders(f *testing.F) {
	for _, seed := range []struct {
		domain, network string
		port            int32
	}{
		{"example.com", "10.0.0.0/8", 443},
		{"*.example.com", "1.2.3.4", 0},
		{`/^api\.example\.com$/`, "2001:db8::1", 8443},
		{"", "", 0},
		{"*", "not-an-ip", 1},
		{"a'b.example.com", "1.2.3.4", 0},
		{`/^a'b$/`, "1.2.3.4", 0},
		{"a\"b.example.com", "::1", 65535},
		{"#comment", "1.2.3.4", 0},
		{"-", "1.2.3.4", 0},
		{"api.0x1f", "::ffff:10.0.0.5", 443},
		{"tcp/api.example.com:443", "tcp/10.0.0.5:443", 0},
		{`/^a:1$/`, "[2001:db8::1]", 53},
	} {
		f.Add(seed.domain, seed.network, seed.port)
	}

	dir := f.TempDir()

	f.Fuzz(func(t *testing.T, domain, network string, port int32) {
		rendered, err := render.Rules(rules(domain, network, port))
		if err != nil {
			return
		}

		text, err := rendered.DocumentFor(v1alpha1.SidecarSpec{})
		if err != nil {
			t.Fatalf("render the document: %v", err)
		}

		file := filepath.Join(dir, "policy.yaml")

		err = os.WriteFile(file, []byte(text), 0o600)
		if err != nil {
			t.Fatalf("write policy: %v", err)
		}

		loaded, err := policy.ReadFile(file)
		if err != nil {
			t.Fatalf("the agent refuses domain=%q network=%q port=%d: %v\n%s", domain, network, port, err, text)
		}

		if !slices.Equal(loaded.AllowIPs, rendered.Networks) {
			t.Fatalf("the agent loaded ips %v, rendered %v:\n%s", loaded.AllowIPs, rendered.Networks, text)
		}

		assertEnforcedAsWritten(t, loaded, domain, network, port, text)

		// The ConfigMap is only rewritten when the document changes, so an unstable
		// render would reload every filtered pod on every reconcile.
		if again, _ := rendered.DocumentFor(v1alpha1.SidecarSpec{}); again != text {
			t.Fatalf("render is not deterministic:\n%s\n%s", text, again)
		}
	})
}

// assertEnforcedAsWritten checks the agent reads each entry back as the rule's own
// destination and port: a value that changes on the way through is a policy change.
func assertEnforcedAsWritten(t *testing.T, loaded *policy.Policy, domain, network string, port int32, text string) {
	t.Helper()

	want := policy.DomainRule{Pattern: strings.TrimSpace(domain), Proto: "", Port: int(port)}
	if port != 0 {
		want.Proto = policy.ProtoTCP
	}

	for _, rule := range loaded.AllowDomainRules {
		if rule.Pattern == "*" || rule != want {
			t.Fatalf("domain %q with port %d is enforced as %+v:\n%s", domain, port, rule, text)
		}
	}

	for _, entry := range loaded.AllowIPs {
		rule, err := policy.ParseIPPortRule(entry)
		if err != nil || rule != (policy.IPPortRule{Addr: strings.TrimSpace(network), Proto: want.Proto, Port: want.Port}) {
			t.Fatalf("network %q with port %d is enforced as %+v (%v):\n%s", network, port, rule, err, text)
		}
	}
}

func rules(domain, network string, port int32) []v1alpha1.EgressRule {
	peer := v1alpha1.EgressPeer{DomainNames: nil, Networks: nil}

	if domain != "" {
		peer.DomainNames = []string{domain}
	}

	if network != "" {
		peer.Networks = []string{network}
	}

	rule := v1alpha1.EgressRule{Name: "fuzz", To: []v1alpha1.EgressPeer{peer}, Ports: nil}

	if port != 0 {
		rule.Ports = []v1alpha1.EgressPort{{Protocol: "TCP", Port: port}}
	}

	return []v1alpha1.EgressRule{rule}
}

// Merging a ClusterEgressPolicy must only ever add destinations: a baseline that
// could drop an entry would silently narrow a namespace's policy.
func FuzzClusterPolicyOnlyAdds(f *testing.F) {
	f.Add("example.com", "other.example.com")
	f.Add("*.example.com", "*.example.com")
	f.Add("a.example.com", "")
	f.Add("", "b.example.com")

	f.Fuzz(func(t *testing.T, namespaced, cluster string) {
		base, err := render.Rules(rules(namespaced, "", 0))
		if err != nil {
			return
		}

		merged, err := render.Rules(rules(namespaced, "", 0), rules(cluster, "", 0))
		if err != nil {
			return
		}

		present := make(map[string]bool, len(merged.Domains))
		for _, entry := range merged.Domains {
			present[entry] = true
		}

		for _, entry := range base.Domains {
			if !present[entry] {
				t.Fatalf("merging %q dropped %q from the namespaced policy", cluster, entry)
			}
		}

		if !strings.Contains(strings.Join(merged.Domains, "\n"), strings.TrimSpace(cluster)) &&
			cluster != "" && !base.Empty() {
			t.Fatalf("merging %q added nothing to %v", cluster, merged.Domains)
		}
	})
}
