package keys_test

import (
	"testing"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/keys"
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
