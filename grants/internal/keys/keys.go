// Package keys creates, stores and loads the Ed25519 keys that sign grant sets
// and workload tokens, and signs and verifies grant sets with them.
package keys

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/wire"
	jose "github.com/go-jose/go-jose/v4"
)

const (
	privateType = "PRIVATE KEY"
	publicType  = "PUBLIC KEY"

	// clockSkew tolerates hosts whose clocks disagree slightly.
	clockSkew = time.Minute
	// maxGrantSetLife bounds how long a captured grant set stays acceptable.
	maxGrantSetLife = 10 * time.Minute
)

var (
	errNotEd25519   = errors.New("not an Ed25519 key")
	errNoKeys       = errors.New("no public keys")
	errBadGrantSet  = errors.New("invalid grant set")
	errNoMatchedKey = errors.New("signed by no trusted key")
)

// Generate makes a new private key.
func Generate() (ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}

	return key, nil
}

// WritePrivate stores key as PKCS #8 PEM, readable by its owner only, and never
// over an existing file.
func WritePrivate(path string, key ed25519.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("encode private key: %w", err)
	}

	return writeNew(path, pem.EncodeToMemory(&pem.Block{Type: privateType, Bytes: der}), 0o600)
}

// WritePublic stores pub as PKIX PEM.
func WritePublic(path string, pub ed25519.PublicKey) error {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("encode public key: %w", err)
	}

	return writeNew(path, pem.EncodeToMemory(&pem.Block{Type: publicType, Bytes: der}), 0o644)
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) //nolint:gosec // an operator-chosen key path
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}

	_, err = f.Write(data)
	closeErr := f.Close()

	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}

	if closeErr != nil {
		return fmt.Errorf("close %s: %w", path, closeErr)
	}

	return nil
}

// LoadPrivate reads a PKCS #8 PEM Ed25519 private key.
func LoadPrivate(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec // an operator-chosen key path
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil || block.Type != privateType {
		return nil, fmt.Errorf("%s: %w: want a %q PEM block", path, errNotEd25519, privateType)
	}

	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}

	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: %w", path, errNotEd25519)
	}

	return key, nil
}

// LoadPublic reads every PKIX PEM Ed25519 public key in a file. Listing the next
// key beside the current one lets a signing key be rotated without a gap.
func LoadPublic(path string) ([]ed25519.PublicKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec // an operator-chosen key path
	if err != nil {
		return nil, fmt.Errorf("read public keys: %w", err)
	}

	var out []ed25519.PublicKey

	for {
		var block *pem.Block

		block, data = pem.Decode(data)
		if block == nil {
			break
		}

		if block.Type != publicType {
			continue
		}

		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse public key: %w", err)
		}

		pub, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%s: %w", path, errNotEd25519)
		}

		out = append(out, pub)
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("%s: %w", path, errNoKeys)
	}

	return out, nil
}

// KeyID is the key's RFC 7638 JWK thumbprint.
func KeyID(pub ed25519.PublicKey) string {
	sum, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return ""
	}

	return base64.RawURLEncoding.EncodeToString(sum)
}

// SignGrantSet signs set as a compact JWS with the grant-set type.
func SignGrantSet(key ed25519.PrivateKey, set wire.GrantSet) (string, error) {
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return "", errNotEd25519
	}

	opts := (&jose.SignerOptions{}).WithType(wire.GrantSetType).WithHeader(jose.HeaderKey("kid"), KeyID(pub))

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, opts)
	if err != nil {
		return "", fmt.Errorf("grant set signer: %w", err)
	}

	payload, err := json.Marshal(set)
	if err != nil {
		return "", fmt.Errorf("encode grant set: %w", err)
	}

	obj, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("sign grant set: %w", err)
	}

	compact, err := obj.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("serialize grant set: %w", err)
	}

	return compact, nil
}

// VerifyGrantSet checks a grant set's signature, type, issuer, audience and
// freshness, and returns it only when all hold.
func VerifyGrantSet(
	compact string, trusted []ed25519.PublicKey, issuer, audience, nonce string, now time.Time,
) (wire.GrantSet, error) {
	var set wire.GrantSet

	obj, err := jose.ParseSignedCompact(compact, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		return set, fmt.Errorf("%w: %w", errBadGrantSet, err)
	}

	if len(obj.Signatures) != 1 {
		return set, fmt.Errorf("%w: want one signature", errBadGrantSet)
	}

	header := obj.Signatures[0].Protected
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); typ != wire.GrantSetType {
		return set, fmt.Errorf("%w: type %q", errBadGrantSet, typ)
	}

	payload, err := verifyWithAny(obj, trusted, header.KeyID)
	if err != nil {
		return set, err
	}

	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()

	err = dec.Decode(&set)
	if err != nil {
		return set, fmt.Errorf("%w: %w", errBadGrantSet, err)
	}

	return set, checkClaims(set, issuer, audience, nonce, now)
}

func verifyWithAny(obj *jose.JSONWebSignature, trusted []ed25519.PublicKey, kid string) ([]byte, error) {
	if len(trusted) == 0 {
		return nil, errNoKeys
	}

	// A named key is tried first; the others still are, so a missing kid only costs time.
	ordered := slices.Clone(trusted)
	slices.SortStableFunc(ordered, func(a, _ ed25519.PublicKey) int {
		if KeyID(a) == kid {
			return -1
		}

		return 0
	})

	for _, pub := range ordered {
		payload, err := obj.Verify(pub)
		if err == nil {
			return payload, nil
		}
	}

	return nil, errNoMatchedKey
}

func checkClaims(set wire.GrantSet, issuer, audience, nonce string, now time.Time) error {
	issued := time.Unix(set.IssuedAt, 0)
	expiry := time.Unix(set.Expiry, 0)

	switch {
	case set.Issuer != issuer:
		return fmt.Errorf("%w: issuer %q, want %q", errBadGrantSet, set.Issuer, issuer)
	case set.Audience != audience:
		return fmt.Errorf("%w: audience %q, want %q", errBadGrantSet, set.Audience, audience)
	case nonce == "" || subtle.ConstantTimeCompare([]byte(set.Nonce), []byte(nonce)) != 1:
		return fmt.Errorf("%w: it does not answer this fetch (nonce)", errBadGrantSet)
	case issued.After(now.Add(clockSkew)):
		return fmt.Errorf("%w: issued in the future", errBadGrantSet)
	case !expiry.After(now.Add(-clockSkew)):
		return fmt.Errorf("%w: expired", errBadGrantSet)
	case expiry.Sub(issued) > maxGrantSetLife:
		return fmt.Errorf("%w: valid for longer than %s", errBadGrantSet, maxGrantSetLife)
	}

	return nil
}
