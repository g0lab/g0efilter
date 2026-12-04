package controller_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g0lab/g0efilter/controller/internal/controller"
)

// The mandatory admission policy accepts a policy volume only from a ConfigMap
// named as the controller names them.
func TestTheMandatoryPolicyAcceptsTheConfigMapsTheControllerRenders(t *testing.T) {
	t.Parallel()

	path := filepath.Join("..", "..", "..", "deploy", "mandatory", "admission-policy.yaml")

	raw, err := os.ReadFile(path) //nolint:gosec // a fixed repository path
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	prefix := strings.TrimSuffix(controller.ConfigMapNameFor("web"), "web")
	if !strings.Contains(string(raw), "startsWith('"+prefix+"')") {
		t.Errorf("%s does not accept ConfigMaps named %s*", path, prefix)
	}
}
