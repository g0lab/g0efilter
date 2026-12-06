package keys_test

import (
	"crypto/ed25519"
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/keys"
	"github.com/g0lab/g0efilter/grants/internal/wire"
	jose "github.com/go-jose/go-jose/v4"
)

// Whatever arrives where a grant set should be, nothing unsigned by the trusted
// key may verify, and nothing may panic.
func FuzzVerifyGrantSet(f *testing.F) {
	key, err := keys.Generate()
	if err != nil {
		f.Fatal(err)
	}

	now := time.Now()

	signed, err := keys.SignGrantSet(key, grantSet(now))
	if err != nil {
		f.Fatal(err)
	}

	for _, seed := range []string{signed, "", "a.b.c", "eyJhbGciOiJub25lIn0.e30.", signed + "x"} {
		f.Add(seed)
	}

	other, err := keys.Generate()
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, compact string) {
		_, err := keys.VerifyGrantSet(compact, public(other), issuer, workload, nonce, now)
		if err == nil {
			t.Fatalf("a set no trusted key signed verified: %q", compact)
		}
	})
}

// fuzzNow is fixed to a whole second, so the skew and lifetime edges are exact.
//
//nolint:gochecknoglobals // a constant instant; time.Time cannot be a const
var fuzzNow = time.Unix(1_800_000_000, 0)

// claimsHold is the acceptance rule worked out on plain integers, apart from the
// time arithmetic VerifyGrantSet uses: a minute of skew, ten minutes of life.
func claimsHold(typ, iss, aud, gotNonce string, iat, exp int64) bool {
	const skew, life = 60, 600

	now := fuzzNow.Unix()

	return typ == wire.GrantSetType && iss == issuer && aud == workload && gotNonce == nonce &&
		iat <= now+skew && exp > now-skew && exp <= iat+life
}

func isSigned(got wire.GrantSet, iat, exp int64) bool {
	return got.Issuer == issuer && got.Audience == workload && got.Nonce == nonce &&
		got.IssuedAt == iat && got.Expiry == exp
}

func signClaims(t *testing.T, key ed25519.PrivateKey, typ string, set wire.GrantSet) (string, bool) {
	t.Helper()

	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ))

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, opts)
	if err != nil {
		return "", false
	}

	payload, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("encode grant set: %v", err)
	}

	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("sign grant set: %v", err)
	}

	compact, err := obj.CompactSerialize()
	if err != nil {
		t.Fatalf("serialize grant set: %v", err)
	}

	return compact, true
}

// The trusted key's signature is necessary, never sufficient: whatever it signs
// verifies only when its type, issuer, audience, nonce and lifetime all hold.
func FuzzATrustedSignatureNeverVouchesForClaimsThatDoNotHold(f *testing.F) {
	key, err := keys.Generate()
	if err != nil {
		f.Fatal(err)
	}

	now := fuzzNow.Unix()

	for _, seed := range []struct {
		typ, iss, aud, nonce string
		iat, exp             int64
	}{
		{wire.GrantSetType, issuer, workload, nonce, now, now + 300},
		{wire.GrantSetType, issuer, workload, nonce, now + 60, now + 660},
		{wire.GrantSetType, issuer, workload, nonce, now + 61, now + 300},
		{wire.GrantSetType, issuer, workload, nonce, now - 600, now - 60},
		{wire.GrantSetType, issuer, workload, nonce, now - 600, now - 59},
		{wire.GrantSetType, issuer, workload, nonce, now - 601, now},
		{wire.GrantSetType, issuer, workload, "", now, now + 300},
		{wire.GrantSetType, issuer, "agent-two", nonce, now, now + 300},
		{wire.GrantSetType, issuer + "/", workload, nonce, now, now + 300},
		{"JWT", issuer, workload, nonce, now, now + 300},
		{"", issuer, workload, nonce, now, now + 300},
		{wire.GrantSetType, issuer, workload, nonce, math.MinInt64, math.MaxInt64},
		{wire.GrantSetType, issuer, workload, nonce, math.MaxInt64 - 100, math.MaxInt64},
	} {
		f.Add(seed.typ, seed.iss, seed.aud, seed.nonce, seed.iat, seed.exp)
	}

	f.Fuzz(func(t *testing.T, typ, iss, aud, gotNonce string, iat, exp int64) {
		set := grantSet(fuzzNow)
		set.Issuer, set.Audience, set.Nonce, set.IssuedAt, set.Expiry = iss, aud, gotNonce, iat, exp

		compact, ok := signClaims(t, key, typ, set)
		if !ok {
			return
		}

		got, err := keys.VerifyGrantSet(compact, public(key), issuer, workload, nonce, fuzzNow)

		want := claimsHold(typ, iss, aud, gotNonce, iat, exp)
		if (err == nil) != want {
			t.Fatalf("typ=%q iss=%q aud=%q nonce=%q iat=%d exp=%d: verified=%v (%v), want %v",
				typ, iss, aud, gotNonce, iat, exp, err == nil, err, want)
		}

		if err == nil && !isSigned(got, iat, exp) {
			t.Fatalf("verified %+v, which is not the set signed", got)
		}
	})
}
