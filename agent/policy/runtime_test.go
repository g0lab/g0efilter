package policy_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/g0lab/g0efilter/agent/policy"
)

// runtimeDocument is a policy with a runtime block, as the controller writes them;
// controller/internal/render checks the agent reads what it really renders.
const runtimeDocument = "allowlist:\n  domains:\n    - 'api.example.com'\n" +
	`runtime: {"mode":"dns-strict","enforcement":"audit"}` + "\n"

func writePolicy(t *testing.T, body string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "policy.yaml")

	err := os.WriteFile(path, []byte(body), 0o600)
	if err != nil {
		t.Fatalf("write policy: %v", err)
	}

	return path
}

// Docker and Compose users write no runtime block, and must keep their environment.
func TestAPolicyWithoutARuntimeBlockLeavesItUnset(t *testing.T) {
	t.Parallel()

	pol, err := policy.ReadFile(writePolicy(t, "allowlist:\n  domains:\n    - 'api.example.com'\n"))
	if err != nil {
		t.Fatalf("ReadFile() = %v", err)
	}

	if pol.Runtime != nil {
		t.Errorf("runtime = %+v, want nil", pol.Runtime)
	}
}

// The hash covers the exact bytes parsed, so a reload is never attributed to unread content.
func TestThePolicyHashCoversTheBytesThatWereParsed(t *testing.T) {
	t.Parallel()

	first, err := policy.ReadFile(writePolicy(t, runtimeDocument))
	if err != nil {
		t.Fatalf("ReadFile() = %v", err)
	}

	same, err := policy.ReadFile(writePolicy(t, runtimeDocument))
	if err != nil {
		t.Fatalf("ReadFile() = %v", err)
	}

	if first.Hash == "" {
		t.Fatal("the policy hash is empty")
	}

	if first.Hash != same.Hash {
		t.Errorf("identical documents hashed differently: %s vs %s", first.Hash, same.Hash)
	}

	changed, err := policy.ReadFile(writePolicy(t, runtimeDocument+"# trailing\n"))
	if err != nil {
		t.Fatalf("ReadFile() = %v", err)
	}

	if changed.Hash == first.Hash {
		t.Error("a changed document kept the same hash")
	}
}

// A runtime block the agent cannot understand must not take the allowlist with it.
func TestAnUnknownRuntimeKeyIsIgnored(t *testing.T) {
	t.Parallel()

	document := "allowlist:\n  domains:\n    - 'api.example.com'\n" +
		`runtime: {"mode":"https","somethingNew":true}` + "\n"

	pol, err := policy.ReadFile(writePolicy(t, document))
	if err != nil {
		t.Fatalf("ReadFile() = %v", err)
	}

	if pol.Runtime == nil || pol.Runtime.Mode != "https" {
		t.Errorf("runtime = %+v, want mode https", pol.Runtime)
	}
}

// The controller refuses the same upstreams at admission through this function.
func TestADNSUpstreamMustBeAHostAndAPortTheProxyCanDial(t *testing.T) {
	t.Parallel()

	valid := []string{"10.96.0.10:53", "[fd00::10]:53", "kube-dns.kube-system.svc:5353"}

	err := policy.ValidateDNSUpstreams(valid)
	if err != nil {
		t.Errorf("ValidateDNSUpstreams(%v) = %v, want nil", valid, err)
	}

	for _, upstream := range []string{"10.96.0.10", ":53", "10.96.0.10:0", "10.96.0.10:65536", "10.96.0.10:dns"} {
		err = policy.ValidateDNSUpstreams([]string{upstream})
		if !errors.Is(err, policy.ErrInvalidDNSUpstream) {
			t.Errorf("ValidateDNSUpstreams([%q]) = %v, want ErrInvalidDNSUpstream", upstream, err)
		}
	}
}
