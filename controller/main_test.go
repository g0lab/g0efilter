package main

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/g0lab/g0efilter/controller/api/v1alpha1"
	g0webhook "github.com/g0lab/g0efilter/controller/internal/webhook"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllertest"
)

func TestNewSchemeRegistersPolicyTypes(t *testing.T) {
	t.Parallel()

	scheme, err := newScheme()
	if err != nil {
		t.Fatalf("newScheme() = %v", err)
	}

	gvks, _, err := scheme.ObjectKinds(&v1alpha1.EgressPolicy{})
	if err != nil {
		t.Fatalf("EgressPolicy is not registered: %v", err)
	}

	if len(gvks) != 1 || gvks[0].Group != v1alpha1.GroupVersion.Group {
		t.Errorf("EgressPolicy GVKs = %v", gvks)
	}
}

func TestCertificateSourceModes(t *testing.T) {
	t.Parallel()

	err := setupCertificates(nil, options{certSource: certSourceExternal})
	if err != nil {
		t.Errorf("external certificate source = %v", err)
	}

	err = setupCertificates(nil, options{certSource: "invalid"})
	if !errors.Is(err, errCertSource) {
		t.Errorf("invalid certificate source = %v, want %v", err, errCertSource)
	}
}

func TestDisabledWebhookDoesNotRequireAManager(t *testing.T) {
	t.Parallel()

	err := startWebhook(nil, options{})
	if err != nil {
		t.Errorf("disabled webhook = %v", err)
	}
}

func TestAReplicaIsReadyOnlyOnceAdmissionCanBeAnsweredFromItsCache(t *testing.T) {
	t.Parallel()

	scheme, err := newScheme()
	if err != nil {
		t.Fatalf("newScheme() = %v", err)
	}

	policies := v1alpha1.GroupVersion.WithKind("EgressPolicy")
	byKind := map[schema.GroupVersionKind]cache.SharedIndexInformer{policies: controllertest.NewFakeInformer()}
	informers := &informertest.FakeInformers{Scheme: scheme, InformersByGVK: byKind}
	check := cacheSynced(informers, g0webhook.CachedObjects())
	request := httptest.NewRequestWithContext(t.Context(), "GET", "/readyz", nil)

	err = check(request)
	if !errors.Is(err, errCacheNotSynced) {
		t.Errorf("readiness before the policies are cached = %v, want %v", err, errCacheNotSynced)
	}

	byKind[policies] = controllertest.NewFakeInformer(controllertest.Synced)

	err = check(request)
	if err != nil {
		t.Errorf("readiness once everything is cached = %v", err)
	}
}

func TestTheWebhookKeepsServingBrieflyAfterATerminationSignal(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		signaled, signal := context.WithCancel(t.Context())
		ctx := delayCancel(signaled, webhookDrain)

		signal()
		time.Sleep(webhookDrain - time.Second)
		synctest.Wait()

		if ctx.Err() != nil {
			t.Fatal("the webhook stopped while the API server may still call it")
		}

		time.Sleep(time.Second)
		synctest.Wait()

		if ctx.Err() == nil {
			t.Error("the webhook never stopped")
		}
	})
}
