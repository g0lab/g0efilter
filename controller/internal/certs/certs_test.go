package certs_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/g0lab/g0efilter/controller/internal/certs"
	admissionregv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func options(t *testing.T) certs.Options {
	t.Helper()

	//nolint:gosec // object names, not credentials
	return certs.Options{
		Namespace:   "g0efilter-system",
		SecretName:  "g0efilter-webhook-cert",
		ServiceName: "g0efilter-webhook",
		WebhookName: "g0efilter-sidecar-injector",
		Dir:         t.TempDir(),
	}
}

//nolint:ireturn // the fake builder returns the client interface
func newClient(t *testing.T, objects ...client.Object) client.WithWatch {
	t.Helper()

	scheme := runtime.NewScheme()

	err := clientgoscheme.AddToScheme(scheme)
	if err != nil {
		t.Fatalf("scheme: %v", err)
	}

	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
}

func webhookConfiguration(name string) *admissionregv1.MutatingWebhookConfiguration {
	return &admissionregv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Webhooks: []admissionregv1.MutatingWebhook{{
			Name:         "sidecar.g0efilter.g0lab.com",
			ClientConfig: admissionregv1.WebhookClientConfig{CABundle: nil},
		}},
	}
}

func readCert(t *testing.T, dir string) *x509.Certificate {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join(dir, "tls.crt")) //nolint:gosec // a test temporary directory
	if err != nil {
		t.Fatalf("read the certificate: %v", err)
	}

	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("the written certificate is not PEM")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse the certificate: %v", err)
	}

	return cert
}

func TestEnsureIssuesAndPublishesACertificate(t *testing.T) {
	t.Parallel()

	opts := options(t)
	c := newClient(t, webhookConfiguration(opts.WebhookName))

	err := certs.Ensure(context.Background(), c, opts)
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}

	cert := readCert(t, opts.Dir)

	// The API server dials the Service by name, so the certificate has to carry it.
	err = cert.VerifyHostname("g0efilter-webhook.g0efilter-system.svc")
	if err != nil {
		t.Errorf("the certificate is not valid for the Service name: %v", err)
	}

	key, err := os.ReadFile(filepath.Join(opts.Dir, "tls.key"))
	if err != nil || len(key) == 0 {
		t.Fatalf("the private key was not written: %v", err)
	}

	var stored corev1.Secret

	err = c.Get(context.Background(), client.ObjectKey{Namespace: opts.Namespace, Name: opts.SecretName}, &stored)
	if err != nil {
		t.Fatalf("the Secret was not created: %v", err)
	}

	// Without the caBundle the API server cannot verify the webhook, and under
	// failurePolicy Fail that blocks pod creation in every opted-in namespace.
	var configuration admissionregv1.MutatingWebhookConfiguration

	err = c.Get(context.Background(), client.ObjectKey{Name: opts.WebhookName}, &configuration)
	if err != nil {
		t.Fatalf("get the webhook configuration: %v", err)
	}

	if !bytes.Equal(configuration.Webhooks[0].ClientConfig.CABundle, stored.Data["tls.crt"]) {
		t.Error("the published caBundle is not the certificate that was issued")
	}
}

// A restart, or a second replica, must serve the certificate already published
// rather than issue one the API server does not trust.
func TestEnsureReusesTheStoredCertificate(t *testing.T) {
	t.Parallel()

	opts := options(t)
	c := newClient(t, webhookConfiguration(opts.WebhookName))

	err := certs.Ensure(context.Background(), c, opts)
	if err != nil {
		t.Fatalf("first ensure: %v", err)
	}

	first := readCert(t, opts.Dir)

	err = certs.Ensure(context.Background(), c, opts)
	if err != nil {
		t.Fatalf("second ensure: %v", err)
	}

	if readCert(t, opts.Dir).SerialNumber.Cmp(first.SerialNumber) != 0 {
		t.Error("the certificate was reissued instead of reused")
	}
}

func TestEnsureReplacesUnusableMaterial(t *testing.T) {
	t.Parallel()

	opts := options(t)

	broken := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: opts.SecretName, Namespace: opts.Namespace},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{"tls.crt": []byte("not a certificate"), "tls.key": []byte("nor a key")},
	}

	c := newClient(t, broken, webhookConfiguration(opts.WebhookName))

	err := certs.Ensure(context.Background(), c, opts)
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}

	err = readCert(t, opts.Dir).VerifyHostname("g0efilter-webhook.g0efilter-system.svc")
	if err != nil {
		t.Errorf("the broken certificate was not replaced: %v", err)
	}
}

// A stored certificate the API server would refuse is replaced, not served.
func TestEnsureReplacesACertificateTheAPIServerWouldRefuse(t *testing.T) {
	t.Parallel()

	now := time.Now()

	for name, tc := range map[string]struct {
		from, until time.Time
		usage       x509.ExtKeyUsage
		kept        bool
	}{
		"valid now, for a server": {now.Add(-time.Hour), now.AddDate(1, 0, 0), x509.ExtKeyUsageServerAuth, true},
		"not valid yet":           {now.Add(time.Hour), now.AddDate(1, 0, 0), x509.ExtKeyUsageServerAuth, false},
		"expired":                 {now.AddDate(-1, 0, 0), now.Add(-time.Hour), x509.ExtKeyUsageServerAuth, false},
		"for a client":            {now.Add(-time.Hour), now.AddDate(1, 0, 0), x509.ExtKeyUsageClientAuth, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			opts := options(t)
			stored := storedCertificate(t, opts, tc.from, tc.until, tc.usage)
			c := newClient(t, stored, webhookConfiguration(opts.WebhookName))

			err := certs.Ensure(t.Context(), c, opts)
			if err != nil {
				t.Fatalf("ensure: %v", err)
			}

			served := readCert(t, opts.Dir).SerialNumber.Int64() == storedSerial
			if served != tc.kept {
				t.Errorf("the stored certificate is served: %v, want %v", served, tc.kept)
			}
		})
	}
}

const storedSerial = 42

func storedCertificate(
	t *testing.T, opts certs.Options, from, until time.Time, usage x509.ExtKeyUsage,
) *corev1.Secret {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(storedSerial), DNSNames: opts.DNSNames(), NotBefore: from, NotAfter: until,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		BasicConstraintsValid: true, IsCA: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: opts.SecretName, Namespace: opts.Namespace},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			"tls.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			"tls.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}),
		},
	}
}

func TestEnsureKeepsThePreviousCertificateTrustedDuringRotation(t *testing.T) {
	t.Parallel()

	opts := options(t)
	oldOpts := opts
	oldOpts.ServiceName = "old-webhook"
	oldOpts.Dir = t.TempDir()

	c := newClient(t, webhookConfiguration(opts.WebhookName))

	err := certs.Ensure(context.Background(), c, oldOpts)
	if err != nil {
		t.Fatalf("issue old certificate: %v", err)
	}

	var before corev1.Secret

	key := client.ObjectKey{Namespace: opts.Namespace, Name: opts.SecretName}

	err = c.Get(context.Background(), key, &before)
	if err != nil {
		t.Fatalf("get old certificate: %v", err)
	}

	err = certs.Ensure(context.Background(), c, opts)
	if err != nil {
		t.Fatalf("rotate certificate: %v", err)
	}

	var configuration admissionregv1.MutatingWebhookConfiguration

	err = c.Get(context.Background(), client.ObjectKey{Name: opts.WebhookName}, &configuration)
	if err != nil {
		t.Fatalf("get webhook configuration: %v", err)
	}

	bundle := configuration.Webhooks[0].ClientConfig.CABundle
	if !bytes.Contains(bundle, before.Data["tls.crt"]) {
		t.Error("the caBundle dropped the certificate another replica may still serve")
	}

	if readCert(t, opts.Dir).SerialNumber.Cmp(readCert(t, oldOpts.Dir).SerialNumber) == 0 {
		t.Error("the certificate was not rotated for the new Service name")
	}
}

func TestRenewerRunsOnEveryReplica(t *testing.T) {
	t.Parallel()

	if (certs.Renewer{}).NeedLeaderElection() {
		t.Error("a non-leader replica would never refresh its local serving certificate")
	}
}

// The controller can be deployed without the webhook overlay, and a missing
// configuration must not stop it starting.
func TestEnsureToleratesAMissingWebhookConfiguration(t *testing.T) {
	t.Parallel()

	opts := options(t)

	err := certs.Ensure(context.Background(), newClient(t), opts)
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}

	readCert(t, opts.Dir)
}

func validatingConfiguration(name string) *admissionregv1.ValidatingWebhookConfiguration {
	return &admissionregv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Webhooks: []admissionregv1.ValidatingWebhook{{
			Name:         "policy.g0efilter.g0lab.com",
			ClientConfig: admissionregv1.WebhookClientConfig{CABundle: nil},
		}},
	}
}

// The validating webhook fails closed, so without a caBundle no policy can be edited at all.
func TestEnsurePublishesToTheValidatingWebhook(t *testing.T) {
	t.Parallel()

	opts := options(t)
	c := newClient(t, webhookConfiguration(opts.WebhookName), validatingConfiguration(opts.WebhookName))

	err := certs.Ensure(context.Background(), c, opts)
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}

	var stored corev1.Secret

	err = c.Get(context.Background(), client.ObjectKey{Namespace: opts.Namespace, Name: opts.SecretName}, &stored)
	if err != nil {
		t.Fatalf("the Secret was not created: %v", err)
	}

	var configuration admissionregv1.ValidatingWebhookConfiguration

	err = c.Get(context.Background(), client.ObjectKey{Name: opts.WebhookName}, &configuration)
	if err != nil {
		t.Fatalf("get the validating webhook configuration: %v", err)
	}

	if !bytes.Equal(configuration.Webhooks[0].ClientConfig.CABundle, stored.Data["tls.crt"]) {
		t.Error("the published caBundle is not the certificate that was issued")
	}
}

// Only the mutating overlay may be installed, so a missing validating config must not block startup.
func TestEnsureToleratesAMissingValidatingConfiguration(t *testing.T) {
	t.Parallel()

	opts := options(t)
	c := newClient(t, webhookConfiguration(opts.WebhookName))

	err := certs.Ensure(context.Background(), c, opts)
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}

	readCert(t, opts.Dir)
}

func publishedBundle(t *testing.T, c client.Client, name string) []byte {
	t.Helper()

	var configuration admissionregv1.MutatingWebhookConfiguration

	err := c.Get(context.Background(), client.ObjectKey{Name: name}, &configuration)
	if err != nil {
		t.Fatalf("get the webhook configuration: %v", err)
	}

	return configuration.Webhooks[0].ClientConfig.CABundle
}

// A configuration created after the controller, or replaced by a deploy tool, has no
// caBundle, and under failurePolicy Fail no pod is admitted until it gets one.
func TestARecreatedWebhookConfigurationIsTrustedAgainWithinMinutes(t *testing.T) {
	t.Parallel()

	opts := options(t)
	c := newClient(t)

	err := certs.Ensure(context.Background(), c, opts)
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		go func() { _ = certs.Renewer{Client: c, Opts: opts}.Start(ctx) }()

		err := c.Create(ctx, webhookConfiguration(opts.WebhookName))
		if err != nil {
			t.Fatalf("create the webhook configuration: %v", err)
		}

		time.Sleep(2 * time.Minute)
		synctest.Wait()

		if len(publishedBundle(t, c, opts.WebhookName)) == 0 {
			t.Error("the caBundle was not published again")
		}
	})
}

// The serving certificate is reloaded whenever its file changes.
func TestAnUnchangedCertificateIsNotRewritten(t *testing.T) {
	t.Parallel()

	opts := options(t)
	c := newClient(t, webhookConfiguration(opts.WebhookName))

	var before os.FileInfo

	for range 2 {
		err := certs.Ensure(context.Background(), c, opts)
		if err != nil {
			t.Fatalf("ensure: %v", err)
		}

		written, err := os.Stat(filepath.Join(opts.Dir, "tls.crt"))
		if err != nil {
			t.Fatalf("stat the certificate: %v", err)
		}

		if before != nil && !os.SameFile(before, written) {
			t.Error("the certificate file was replaced by an identical one")
		}

		before = written
	}
}

// Every replica publishes at startup, so on a new install one of them loses the race.
func TestEnsureRetriesWhenAnotherReplicaPublishesFirst(t *testing.T) {
	t.Parallel()

	opts := options(t)
	conflicts := 1
	c := interceptor.NewClient(newClient(t, webhookConfiguration(opts.WebhookName)), interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, object client.Object, o ...client.UpdateOption) error {
			if conflicts > 0 {
				conflicts--

				return apierrors.NewConflict(schema.GroupResource{Resource: "webhooks"}, object.GetName(), nil)
			}

			return c.Update(ctx, object, o...)
		},
	})

	err := certs.Ensure(context.Background(), c, opts)
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}

	if len(publishedBundle(t, c, opts.WebhookName)) == 0 {
		t.Error("the caBundle was not published")
	}
}
