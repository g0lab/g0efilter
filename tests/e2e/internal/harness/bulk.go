package harness

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// BulkName is the bulk server's name on a stack's network, which Docker's resolver
// answers, so every mode resolves it as it would any allowed name.
const BulkName = "bulk.e2e.test"

const testerCA = "/tmp/bulk-ca.pem"

// BulkServer serves HTTP on 80 and 8080 and HTTPS on 443 and 8443 beside a stack,
// with a certificate made for the run, for measuring traffic through the agent.
type BulkServer struct {
	IP     string
	caFile string
}

// StartBulkServer runs the DNS fixture as a bulk server beside s.
func StartBulkServer(t *testing.T, s *Stack) *BulkServer {
	t.Helper()

	dir := t.TempDir()

	err := os.Chmod(dir, 0o755) //nolint:gosec // read by the container user
	if err != nil {
		t.Fatalf("chmod %s: %v", dir, err)
	}

	buildDNSFixture(t, filepath.Join(dir, "dnsfixture"))
	writeHostFile(t, filepath.Join(dir, dnsFixtureRecords), "")
	writeBulkCertificate(t, dir)

	container := startCompanion(t, s, companion{
		image: imageOf(t, s.NotifySink), entrypoint: dnsFixtureDir + "/dnsfixture",
		cmd: []string{
			"serve", dnsFixtureDir + "/" + dnsFixtureRecords, ":" + dnsFixturePort,
			":80", ":8080", "tls::443", "tls::8443",
		},
		binds: []string{dir + ":" + dnsFixtureDir + ":ro"}, ready: dnsFixtureReady, alias: BulkName,
		inAgent: false,
	})

	return &BulkServer{IP: IPOf(t, container), caFile: filepath.Join(dir, "cert.pem")}
}

// writeBulkCertificate makes a self-signed certificate for BulkName, which clients
// trust as their only root, so nothing skips verification.
func writeBulkCertificate(t *testing.T, dir string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate a key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: BulkName},
		DNSNames:              []string{BulkName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create a certificate: %v", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal the key: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	writeHostFile(t, filepath.Join(dir, "cert.pem"), string(certPEM))
	// A throwaway key made for this run, readable by the fixture's container user.
	writeHostFile(t, filepath.Join(dir, "key.pem"), string(keyPEM))
}

// BulkRate downloads url once from the workload and returns bytes a second.
func (s *Stack) BulkRate(t *testing.T, b *BulkServer, url string) float64 {
	t.Helper()

	return s.measure(t, b, "bytes_per_second", "bulk", url, testerCA)
}

// RequestRate completes requests GETs of url from the workload, concurrency at a
// time and each on a new connection, and returns requests a second.
func (s *Stack) RequestRate(t *testing.T, b *BulkServer, url string, requests, concurrency int) float64 {
	t.Helper()

	return s.measure(t, b, "requests_per_second", "rate", url, testerCA,
		strconv.Itoa(requests), strconv.Itoa(concurrency))
}

// StressRate completes requests GETs of url as RequestRate does, while streams
// downloads of bulkURL repeat, and returns requests and bytes a second.
func (s *Stack) StressRate(
	t *testing.T, b *BulkServer, url string, requests, concurrency int, bulkURL string, streams int,
) (float64, float64) {
	t.Helper()

	values := s.measureAll(t, b, "stress", url, testerCA, strconv.Itoa(requests), strconv.Itoa(concurrency),
		bulkURL, strconv.Itoa(streams))

	return values["requests_per_second"], values["bytes_per_second"]
}

func (s *Stack) measure(t *testing.T, b *BulkServer, field string, args ...string) float64 {
	t.Helper()

	value, ok := s.measureAll(t, b, args...)[field]
	if !ok {
		t.Fatalf("%v printed no %s", args, field)
	}

	return value
}

// measureAll runs the fixture's client in the workload and returns every rate it printed.
func (s *Stack) measureAll(t *testing.T, b *BulkServer, args ...string) map[string]float64 {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), execTimeout)
	defer cancel()

	err := s.Tester.CopyFileToContainer(ctx, b.caFile, testerCA, 0o644)
	if err != nil {
		t.Fatalf("copy the bulk server's certificate into the tester: %v", err)
	}

	res := s.ExecTester(t, append([]string{s.testerFixture(t)}, args...)...)
	if res.ExitCode != 0 {
		t.Fatalf("%v: exit %d: %s", args, res.ExitCode, res.Output)
	}

	values := map[string]float64{}

	for line := range strings.SplitSeq(res.Output, "\n") {
		name, value, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok || !strings.HasSuffix(name, "_per_second") {
			continue
		}

		number, err := strconv.ParseFloat(value, 64)
		if err == nil {
			values[name] = number
		}
	}

	if len(values) == 0 {
		t.Fatalf("%v printed no rate: %s", args, res.Output)
	}

	return values
}
