package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

// MaxCertLife bounds a self-signed certificate, which has no revocation.
const MaxCertLife = 397 * 24 * time.Hour

var errCert = errors.New("self-signed certificate")

// SelfSignedTLS makes a self-signed ECDSA P-256 server certificate for hosts,
// names or addresses, and its PKCS #8 key, both PEM. It suits a test or a single
// host whose relays trust the certificate directly.
func SelfSignedTLS(hosts []string, life time.Duration, now time.Time) ([]byte, []byte, error) {
	if len(hosts) == 0 || life <= 0 || life > MaxCertLife {
		return nil, nil, fmt.Errorf("%w: need a host and a lifetime up to %s", errCert, MaxCertLife)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errCert, err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errCert, err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: hosts[0]},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(life),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}

	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errCert, err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errCert, err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: privateType, Bytes: keyDER}), nil
}

// WriteNew writes data to a file that must not exist yet.
func WriteNew(path string, data []byte, mode os.FileMode) error {
	return writeNew(path, data, mode)
}
