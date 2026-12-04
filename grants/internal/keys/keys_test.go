package keys_test

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/keys"
	"github.com/g0lab/g0efilter/grants/internal/wire"
	jose "github.com/go-jose/go-jose/v4"
)

const (
	issuer   = "https://grants.example.test"
	workload = "agent-one"
	nonce    = "made-up-nonce-0123456789"
)

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()

	key, err := keys.Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	return key
}

func public(key ed25519.PrivateKey) []ed25519.PublicKey {
	pub, _ := key.Public().(ed25519.PublicKey)

	return []ed25519.PublicKey{pub}
}

func grantSet(now time.Time) wire.GrantSet {
	return wire.GrantSet{
		Issuer: issuer, Audience: workload, IssuedAt: now.Unix(), Expiry: now.Add(5 * time.Minute).Unix(), Version: 3,
		Nonce: nonce,
		Grants: []wire.Grant{{
			ID: "g1", Host: "api.example.com", Port: 443, Protocol: "tcp",
			Expires: now.Add(5 * time.Minute).UTC().Truncate(time.Second), Approver: "email:alice@example.com", Request: "r1",
		}},
	}
}

func TestASignedGrantSetVerifiesWithItsKey(t *testing.T) {
	t.Parallel()

	key := newKey(t)
	now := time.Now()

	compact, err := keys.SignGrantSet(key, grantSet(now))
	if err != nil {
		t.Fatalf("SignGrantSet: %v", err)
	}

	got, err := keys.VerifyGrantSet(compact, public(key), issuer, workload, nonce, now)
	if err != nil {
		t.Fatalf("VerifyGrantSet: %v", err)
	}

	if got.Version != 3 || len(got.Grants) != 1 || got.Grants[0].Host != "api.example.com" {
		t.Errorf("verified set = %+v, want the signed one", got)
	}
}

func TestAGrantSetIsRefusedUnlessEveryCheckHolds(t *testing.T) {
	t.Parallel()

	key := newKey(t)
	other := newKey(t)
	now := time.Now()

	sign := func(set wire.GrantSet) string {
		compact, err := keys.SignGrantSet(key, set)
		if err != nil {
			t.Fatalf("SignGrantSet: %v", err)
		}

		return compact
	}

	stale := grantSet(now.Add(-time.Hour))
	longLived := grantSet(now)
	longLived.Expiry = now.Add(time.Hour).Unix()
	future := grantSet(now.Add(time.Hour))
	replayed := grantSet(now)
	replayed.Nonce = "an-earlier-fetch-0123"

	cases := map[string]struct {
		compact  string
		trusted  []ed25519.PublicKey
		audience string
		issuer   string
	}{
		"signed by an untrusted key":    {sign(grantSet(now)), public(other), workload, issuer},
		"for another workload":          {sign(grantSet(now)), public(key), "agent-two", issuer},
		"from another issuer":           {sign(grantSet(now)), public(key), workload, "https://evil.example"},
		"past its expiry":               {sign(stale), public(key), workload, issuer},
		"valid for longer than allowed": {sign(longLived), public(key), workload, issuer},
		"issued in the future":          {sign(future), public(key), workload, issuer},
		"answering another fetch":       {sign(replayed), public(key), workload, issuer},
		"not a JWS":                     {"not.a.jws", public(key), workload, issuer},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := keys.VerifyGrantSet(tc.compact, tc.trusted, tc.issuer, tc.audience, nonce, now)
			if err == nil {
				t.Error("VerifyGrantSet accepted it")
			}
		})
	}
}

// A workload token is signed with the same algorithm; its type must keep it from
// ever passing for a grant set, whatever its payload.
func TestAnotherSignedObjectCannotPassForAGrantSet(t *testing.T) {
	t.Parallel()

	key := newKey(t)
	now := time.Now()

	payload, err := json.Marshal(grantSet(now))
	if err != nil {
		t.Fatal(err)
	}

	opts := (&jose.SignerOptions{}).WithType("JWT")

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}

	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}

	compact, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}

	_, err = keys.VerifyGrantSet(compact, public(key), issuer, workload, nonce, now)
	if err == nil || !strings.Contains(err.Error(), "type") {
		t.Errorf("VerifyGrantSet = %v, want a type error", err)
	}
}

func TestAGrantSetWithFieldsItDoesNotDefineIsRefused(t *testing.T) {
	t.Parallel()

	key := newKey(t)
	now := time.Now()

	compact, err := keys.SignGrantSet(key, grantSet(now))
	if err != nil {
		t.Fatal(err)
	}

	// Re-sign a payload with an extra field to prove the decoder is strict.
	parts := strings.Split(compact, ".")

	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}

	var doc map[string]any

	err = json.Unmarshal(raw, &doc)
	if err != nil {
		t.Fatal(err)
	}

	doc["allow"] = []string{"*"}

	extra, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key},
		(&jose.SignerOptions{}).WithType(wire.GrantSetType))
	if err != nil {
		t.Fatal(err)
	}

	obj, err := signer.Sign(extra)
	if err != nil {
		t.Fatal(err)
	}

	tampered, _ := obj.CompactSerialize()

	_, err = keys.VerifyGrantSet(tampered, public(key), issuer, workload, nonce, now)
	if err == nil {
		t.Error("VerifyGrantSet accepted a payload with an unknown field")
	}
}

func TestAPrivateKeyRoundTripsAndIsNeverOverwritten(t *testing.T) {
	t.Parallel()

	key := newKey(t)
	privPath := filepath.Join(t.TempDir(), "signing.pem")

	err := keys.WritePrivate(privPath, key)
	if err != nil {
		t.Fatalf("WritePrivate: %v", err)
	}

	err = keys.WritePrivate(privPath, newKey(t))
	if err == nil {
		t.Error("WritePrivate replaced an existing key")
	}

	st, err := os.Stat(privPath)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("private key mode = %v (%v), want 0600", st.Mode().Perm(), err)
	}

	loaded, err := keys.LoadPrivate(privPath)
	if err != nil || !loaded.Equal(key) {
		t.Fatalf("LoadPrivate = %v; want the written key", err)
	}
}

func publicPEM(t *testing.T, key ed25519.PrivateKey) []byte {
	t.Helper()

	der, err := x509.MarshalPKIXPublicKey(public(key)[0])
	if err != nil {
		t.Fatal(err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// Listing the next key beside the current one lets the signing key rotate
// without a moment when relays reject the service's sets.
func TestAPublicKeyFileMayListTheNextKeyForRotation(t *testing.T) {
	t.Parallel()

	current, next := newKey(t), newKey(t)
	both := filepath.Join(t.TempDir(), "both.pub")

	err := os.WriteFile(both, append(publicPEM(t, current), publicPEM(t, next)...), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	trusted, err := keys.LoadPublic(both)
	if err != nil || len(trusted) != 2 {
		t.Fatalf("LoadPublic = %d keys, %v; want 2", len(trusted), err)
	}

	now := time.Now()

	for _, key := range []ed25519.PrivateKey{current, next} {
		compact, err := keys.SignGrantSet(key, grantSet(now))
		if err != nil {
			t.Fatal(err)
		}

		_, err = keys.VerifyGrantSet(compact, trusted, issuer, workload, nonce, now)
		if err != nil {
			t.Errorf("a set signed with key %s failed against both: %v", keys.KeyID(public(key)[0]), err)
		}
	}
}

func TestLoadingAKeyOfTheWrongKindFails(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "junk.pem")

	err := os.WriteFile(path, []byte("not a key"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	_, err = keys.LoadPrivate(path)
	if err == nil {
		t.Error("LoadPrivate accepted a file with no key")
	}

	_, err = keys.LoadPublic(path)
	if err == nil {
		t.Error("LoadPublic accepted a file with no key")
	}
}

func TestAWorkloadTokenLifetimeIsBounded(t *testing.T) {
	t.Parallel()

	key := newKey(t)

	for _, life := range []time.Duration{0, -time.Hour, keys.MaxTokenLife + time.Hour} {
		_, err := keys.IssueWorkloadToken(key, issuer, workload, life, time.Now())
		if err == nil {
			t.Errorf("IssueWorkloadToken accepted a lifetime of %s", life)
		}
	}

	token, err := keys.IssueWorkloadToken(key, issuer, workload, 24*time.Hour, time.Now())
	if err != nil || strings.Count(token, ".") != 2 {
		t.Errorf("IssueWorkloadToken = %q, %v; want a compact JWT", token, err)
	}
}

func TestASelfSignedCertificateServesItsHostsAndNothingElse(t *testing.T) {
	t.Parallel()

	certPEM, keyPEM, err := keys.SelfSignedTLS([]string{"approver", "127.0.0.1"}, 24*time.Hour, time.Now())
	if err != nil {
		t.Fatalf("SelfSignedTLS: %v", err)
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("the certificate and key do not match: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)

	for host, ok := range map[string]bool{"approver": true, "127.0.0.1": true, "evil.example": false} {
		_, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: host})
		if (err == nil) != ok {
			t.Errorf("verify for %s = %v, want ok=%v", host, err, ok)
		}
	}

	for _, life := range []time.Duration{0, keys.MaxCertLife + time.Hour} {
		_, _, err := keys.SelfSignedTLS([]string{"approver"}, life, time.Now())
		if err == nil {
			t.Errorf("SelfSignedTLS accepted a lifetime of %s", life)
		}
	}
}
