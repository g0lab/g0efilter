package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// MaxTokenLife bounds a self-issued workload token: it cannot be revoked one by
// one, only by rotating the token key.
const MaxTokenLife = 366 * 24 * time.Hour

var errTokenLife = errors.New("token lifetime out of range")

// IssueWorkloadToken signs a JWT naming workload as its subject, for a relay
// with no platform identity of its own (plain Docker, a VM).
func IssueWorkloadToken(
	key ed25519.PrivateKey, issuer, workload string, life time.Duration, now time.Time,
) (string, error) {
	if life <= 0 || life > MaxTokenLife {
		return "", fmt.Errorf("%w: %s (max %s)", errTokenLife, life, MaxTokenLife)
	}

	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return "", errNotEd25519
	}

	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), KeyID(pub))

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, opts)
	if err != nil {
		return "", fmt.Errorf("token signer: %w", err)
	}

	id := make([]byte, 16)

	_, err = rand.Read(id)
	if err != nil {
		return "", fmt.Errorf("token id: %w", err)
	}

	claims := jwt.Claims{
		Issuer:    issuer,
		Subject:   workload,
		Audience:  jwt.Audience{issuer},
		IssuedAt:  jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now.Add(-clockSkew)),
		Expiry:    jwt.NewNumericDate(now.Add(life)),
		ID:        hex.EncodeToString(id),
	}

	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		return "", fmt.Errorf("sign token: %w", err)
	}

	return token, nil
}
