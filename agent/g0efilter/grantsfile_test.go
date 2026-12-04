//nolint:testpackage // exercises the unexported policy read and reload path
package g0efilter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/agent/actions"
	"github.com/g0lab/g0efilter/agent/metrics"
)

const baselinePolicy = "allowlist:\n  domains:\n    - 'github.com'\n"

func grantsFile(t *testing.T, contents string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "grants.yaml")

	err := os.WriteFile(path, []byte(contents), 0o600)
	if err != nil {
		t.Fatalf("write grants: %v", err)
	}

	return path
}

func grantsConfig(t *testing.T, mode, grants string) config {
	t.Helper()

	cfg := config{
		policyPath:    policyFile(t, baselinePolicy),
		grantsPath:    grantsFile(t, grants),
		mode:          mode,
		defaultAction: "deny",
		metrics:       metrics.New(),
	}
	cfg.bootstrap = datapathOf(cfg)

	return cfg
}

// fileGrant is a grants file holding one grant that lapses in an hour.
func fileGrant(entry string) string {
	return "grants:\n  - entry: '" + entry + "'\n    expires: '" +
		time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + "'\n"
}

func jsonLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(buf, nil))
}

func TestAGrantsFileIsMergedIntoThePolicy(t *testing.T) {
	t.Parallel()

	cfg := grantsConfig(t, actions.ModeDNSStrict,
		fileGrant("tcp/api.example.com:443"))

	pol, err := readPolicy(cfg, discardLogger())
	if err != nil {
		t.Fatalf("readPolicy: %v", err)
	}

	if len(pol.Grants) != 1 || pol.Grants[0].Entry != "tcp/api.example.com:443" {
		t.Errorf("Grants = %+v, want the grants file's one grant", pol.Grants)
	}

	if pol.GrantsHash == "" || pol.GrantsHash != grantsFileHash(cfg.grantsPath) {
		t.Errorf("GrantsHash = %q, want the hash of the file on disk", pol.GrantsHash)
	}

	if len(pol.AllowDomains) != 1 {
		t.Errorf("AllowDomains = %v; a grant must not become a permanent entry", pol.AllowDomains)
	}
}

// The grants file has a less trusted writer than the policy, so a bad one must
// grant nothing without holding back the policy, which may be a tightening.
func TestABadGrantsFileGrantsNothingAndNeverBlocksThePolicy(t *testing.T) {
	t.Parallel()

	cases := map[string]struct{ mode, grants string }{
		"one that tries to widen the allowlist": {
			actions.ModeDNSStrict,
			"grants: []\nallowlist:\n  domains: ['evil.example']\n",
		},
		"one with a wildcard": {
			actions.ModeDNSStrict,
			fileGrant("*.example.com"),
		},
		"a relay's grant in https mode": {
			actions.ModeHTTPS,
			fileGrant("tcp/api.example.com:443"),
		},
		"a relay's grant in dns mode": {
			actions.ModeDNS,
			fileGrant("tcp/api.example.com:443"),
		},
		"one that is not YAML": {actions.ModeDNS, "grants: [\n"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var buf bytes.Buffer

			pol, err := readPolicy(grantsConfig(t, tc.mode, tc.grants), jsonLogger(&buf))
			if err != nil {
				t.Fatalf("readPolicy failed on a bad grants file; the policy must still load: %v", err)
			}

			if len(pol.Grants) != 0 || pol.GrantsHash != "" {
				t.Errorf("Grants = %+v, hash %q; a rejected file must grant nothing", pol.Grants, pol.GrantsHash)
			}

			if len(pol.AllowDomains) != 1 || pol.AllowDomains[0] != "github.com" {
				t.Errorf("AllowDomains = %v, want the policy's own entry only", pol.AllowDomains)
			}

			if !strings.Contains(buf.String(), `"msg":"policy.grants_rejected"`) {
				t.Errorf("the rejection was not logged: %s", buf.String())
			}
		})
	}
}

func TestAMissingGrantsFileGrantsNothing(t *testing.T) {
	t.Parallel()

	cfg := grantsConfig(t, actions.ModeDNS, "")
	cfg.grantsPath = filepath.Join(t.TempDir(), "absent.yaml")

	pol, err := readPolicy(cfg, discardLogger())
	if err != nil || len(pol.Grants) != 0 || pol.GrantsHash != "" {
		t.Errorf("readPolicy = %+v, %v; want the policy alone", pol, err)
	}
}

func TestTheGrantsPathMustNotBeThePolicy(t *testing.T) {
	t.Parallel()

	path := policyFile(t, baselinePolicy)

	_, err := resolveGrantsPath(config{policyPath: path, grantsPath: path}, discardLogger())
	if !errors.Is(err, errGrantsPathIsPolicy) {
		t.Errorf("resolveGrantsPath = %v, want errGrantsPathIsPolicy", err)
	}
}

// Learning mode rewrites the policy and enforces nothing, so grants have nothing
// to ride on and must not appear to be in force.
func TestTheGrantsFileIsIgnoredWhereThePolicyIsNotWatched(t *testing.T) {
	t.Parallel()

	cfg := grantsConfig(t, actions.ModeDNS, "grants: []\n")
	cfg.learningMode = true

	got, err := resolveGrantsPath(cfg, discardLogger())
	if err != nil || got.grantsPath != "" {
		t.Errorf("resolveGrantsPath = %q, %v; want the grants file dropped", got.grantsPath, err)
	}
}

// acceptReloads stands in for the supervisor, applying every update it is sent.
func acceptReloads(t *testing.T) (chan policyUpdate, <-chan policyUpdate) {
	t.Helper()

	return answerReloads(t, true)
}

// answerReloads stands in for a supervisor that applies, or fails to apply, every update.
func answerReloads(t *testing.T, applied bool) (chan policyUpdate, <-chan policyUpdate) {
	t.Helper()

	reloadCh := make(chan policyUpdate)
	seen := make(chan policyUpdate, 4)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	go func() {
		for {
			select {
			case upd := <-reloadCh:
				seen <- upd

				upd.done <- applied
			case <-ctx.Done():
				return
			}
		}
	}()

	return reloadCh, seen
}

func TestAChangedGrantsFileIsReloadedOnTheNextTick(t *testing.T) {
	t.Parallel()

	cfg := grantsConfig(t, actions.ModeDNSStrict, "grants: []\n")
	reloadCh, seen := acceptReloads(t)
	initial := grantsFileHash(cfg.grantsPath)

	lastGrants := checkGrantsTick(context.Background(), cfg, discardLogger(),
		watched{policy: "policy", grants: initial}, reloadCh).grants
	if lastGrants != initial || len(seen) != 0 {
		t.Fatalf("an unchanged grants file reloaded (%d updates)", len(seen))
	}

	err := os.WriteFile(cfg.grantsPath,
		[]byte(fileGrant("tcp/api.example.com:443")), 0o600)
	if err != nil {
		t.Fatalf("rewrite grants: %v", err)
	}

	next := checkGrantsTick(context.Background(), cfg, discardLogger(),
		watched{policy: "policy", grants: initial}, reloadCh)
	lastHash, lastGrants := next.policy, next.grants

	select {
	case upd := <-seen:
		if len(upd.pol.Grants) != 1 || upd.pol.GrantsHash != lastGrants {
			t.Errorf("update = %+v, want the new grant and its file hash", upd.pol)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a changed grants file sent no reload")
	}

	if lastGrants == initial || lastHash != grantsFileHash(cfg.policyPath) {
		t.Errorf("tick returned (%q, %q), want the policy's hash and the new grants hash", lastHash, lastGrants)
	}
}

func TestAGrantsChangeThatFailsToApplyIsRetriedByThePolicyPoll(t *testing.T) {
	t.Parallel()

	cfg := grantsConfig(t, actions.ModeDNS, "grants: []\n")
	reloadCh, _ := answerReloads(t, false)
	initial := grantsFileHash(cfg.grantsPath)
	policyHash := grantsFileHash(cfg.policyPath)

	err := os.WriteFile(cfg.grantsPath, []byte("grants: []\n# revoked\n"), 0o600)
	if err != nil {
		t.Fatalf("rewrite grants: %v", err)
	}

	next := checkGrantsTick(context.Background(), cfg, discardLogger(),
		watched{policy: policyHash, grants: initial}, reloadCh)
	lastHash, lastGrants := next.policy, next.grants

	if lastGrants == initial {
		t.Error("the changed grants file was not recorded as seen; it would reload every tick")
	}

	if lastHash == policyHash {
		t.Error("the policy hash survived a failed apply, so nothing would retry the change")
	}
}

// An approval relay waits for the hash of the file it wrote before it tells the
// workload a grant is in force.
func TestTheHealthSnapshotNamesTheGrantsFileInForce(t *testing.T) {
	t.Parallel()

	h := &runtimeHealth{}
	h.applyOK(config{mode: actions.ModeDNS, dnsPort: "65053"}, "policy")
	h.applyGrants("abc123")

	data, err := json.Marshal(h.snapshot(time.Now()))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var got map[string]any

	err = json.Unmarshal(data, &got)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if got["grantsHash"] != "abc123" {
		t.Errorf("snapshot = %s, want grantsHash abc123", data)
	}
}

// A reload records the grants bytes it read even when it rejects them, so the
// watcher neither retries a bad file every tick nor mistakes it for another.
func TestARejectedGrantsFileIsStillRecordedAsRead(t *testing.T) {
	t.Parallel()

	cfg := grantsConfig(t, actions.ModeDNSStrict, fileGrant("*.example.com"))

	pol, err := readPolicy(cfg, discardLogger())
	if err != nil {
		t.Fatalf("readPolicy: %v", err)
	}

	if pol.GrantsHash != "" || pol.GrantsRead != grantsFileHash(cfg.grantsPath) {
		t.Errorf("GrantsHash %q, GrantsRead %q; want none in force and the file's hash read",
			pol.GrantsHash, pol.GrantsRead)
	}
}

// The empty grants file is always the same bytes, so a grant a policy reload applied,
// then withdrew, puts back what the watcher last saw; it must still reload.
func TestAGrantsFileAppliedByAPolicyReloadIsNotMistakenForTheOneBeforeIt(t *testing.T) {
	t.Parallel()

	empty := "grants: []\n"
	cfg := grantsConfig(t, actions.ModeDNSStrict, empty)
	reloadCh, applied := acceptReloads(t)
	seen := watched{policy: grantsFileHash(cfg.policyPath), grants: grantsFileHash(cfg.grantsPath)}

	writeFile(t, cfg.grantsPath, fileGrant("tcp/api.example.com:443"))
	writeFile(t, cfg.policyPath, baselinePolicy+"    - 'example.org'\n")

	seen = checkPolicyTick(context.Background(), cfg, discardLogger(), seen, reloadCh)

	if upd := <-applied; len(upd.pol.Grants) != 1 {
		t.Fatalf("the policy reload applied grants %+v, want the new grant", upd.pol.Grants)
	}

	writeFile(t, cfg.grantsPath, empty)

	checkGrantsTick(context.Background(), cfg, discardLogger(), seen, reloadCh)

	select {
	case upd := <-applied:
		if len(upd.pol.Grants) != 0 {
			t.Errorf("the withdrawal reloaded grants %+v, want none", upd.pol.Grants)
		}
	default:
		t.Fatal("the withdrawal was not reloaded; the grant the policy reload applied stays in force")
	}
}

// Replacing the grants file while a reload reads it must leave the watcher
// holding the hash of what was applied, never of the bytes hashed before it.
func TestTheGrantsWatcherRecordsTheBytesAppliedWhenTheFileIsReplacedDuringAReload(t *testing.T) {
	t.Parallel()

	cfg := grantsConfig(t, actions.ModeDNSStrict, "grants: []\n")
	dir := filepath.Dir(cfg.grantsPath)
	versions := []string{fileGrant("tcp/a.example.com:443"), fileGrant("tcp/b.example.com:443")}

	reloadCh := make(chan policyUpdate)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	go func() {
		for i := 0; ctx.Err() == nil; i++ {
			tmp := filepath.Join(dir, ".swap")
			if os.WriteFile(tmp, []byte(versions[i%2]), 0o600) != nil || os.Rename(tmp, cfg.grantsPath) != nil {
				return
			}
		}
	}()

	for range 200 {
		read := make(chan string, 1)

		go func() {
			upd := <-reloadCh
			read <- upd.pol.GrantsRead

			upd.done <- true
		}()

		next := checkGrantsTick(ctx, cfg, discardLogger(), watched{grants: "stale"}, reloadCh)
		if got := <-read; next.grants != got || got == "" {
			t.Fatalf("watcher recorded %q, but the reload applied the grants file hashing to %q", next.grants, got)
		}
	}
}

func TestAGrantsFilePastItsValidUntilPutsNoGrantInForce(t *testing.T) {
	t.Parallel()

	now := time.Now()
	cfg := grantsConfig(t, actions.ModeDNSStrict, fileGrant("tcp/api.example.com:443")+
		"validUntil: '"+now.Add(-time.Second).UTC().Format(time.RFC3339)+"'\n")

	pol, err := readPolicy(cfg, discardLogger())
	if err != nil || len(pol.Grants) != 1 {
		t.Fatalf("readPolicy = %+v, %v; want the grant read", pol, err)
	}

	if active, _ := activeGrants(pol.Grants, now); len(active) != 0 {
		t.Errorf("grants in force = %+v, want none: the relay did not rewrite the file in time", active)
	}
}

func writeFile(t *testing.T, path, contents string) {
	t.Helper()

	err := os.WriteFile(path, []byte(contents), 0o600)
	if err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
