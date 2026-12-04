package repo_test

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

type composeService struct {
	Image       string   `yaml:"image"`
	Entrypoint  []string `yaml:"entrypoint"`
	CapAdd      []string `yaml:"cap_add"`      //nolint:tagliatelle // Docker Compose's key.
	CapDrop     []string `yaml:"cap_drop"`     //nolint:tagliatelle // Docker Compose's key.
	ReadOnly    bool     `yaml:"read_only"`    //nolint:tagliatelle // Docker Compose's key.
	SecurityOpt []string `yaml:"security_opt"` //nolint:tagliatelle // Docker Compose's key.
	Healthcheck *struct {
		Test    []string `yaml:"test"`
		Disable bool     `yaml:"disable"`
	} `yaml:"healthcheck"`
}

func readComposeServices(t *testing.T, name string) map[string]composeService {
	t.Helper()

	content, err := os.ReadFile(filepath.Join("..", "..", name)) //nolint:gosec // a fixed repository path
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}

	var compose struct {
		Services map[string]composeService `yaml:"services"`
	}

	err = yaml.Unmarshal(content, &compose)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}

	return compose.Services
}

func assertComposeSecurity(t *testing.T, service composeService, add []string) {
	t.Helper()

	if !service.ReadOnly {
		t.Error("root filesystem is writable")
	}

	if !reflect.DeepEqual(service.CapDrop, []string{"ALL"}) {
		t.Errorf("cap_drop = %v, want [ALL]", service.CapDrop)
	}

	if !reflect.DeepEqual(service.CapAdd, add) {
		t.Errorf("cap_add = %v, want %v", service.CapAdd, add)
	}

	if !reflect.DeepEqual(service.SecurityOpt, []string{"no-new-privileges"}) {
		t.Errorf("security_opt = %v, want [no-new-privileges]", service.SecurityOpt)
	}
}

func TestComposeImagesAreHardened(t *testing.T) {
	t.Parallel()

	published := readComposeServices(t, "examples/docker-compose.yaml")
	assertComposeSecurity(t, published["g0efilter"], []string{"NET_ADMIN"})

	built := readComposeServices(t, "examples/build/compose.yaml")
	assertComposeSecurity(t, built["g0efilter"], []string{"NET_ADMIN"})
	assertComposeSecurity(t, built["g0efilter-controller"], nil)
}

// Every service in the grants example is hardened, and only the agent and the
// volume set-up hold a capability.
func TestGrantsExampleServicesAreHardened(t *testing.T) {
	t.Parallel()

	capabilities := map[string][]string{"g0efilter": {"NET_ADMIN"}, "init": {"CHOWN"}}

	services := readComposeServices(t, "examples/grants/compose.yaml")
	if len(services) == 0 {
		t.Fatal("examples/grants/compose.yaml defines no services")
	}

	for name, service := range services {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assertComposeSecurity(t, service, capabilities[name])
		})
	}
}

// The grants services share g0efilter's image without NET_ADMIN, so neither their
// entrypoint nor healthcheck may exec the agent, whose file capability stops it.
func TestGrantsExampleServicesRunTheGrantsBinary(t *testing.T) {
	t.Parallel()

	var checked []string

	for name, service := range readComposeServices(t, "examples/grants/compose.yaml") {
		if !strings.Contains(service.Image, "g0lab/g0efilter:") || slices.Contains(service.CapAdd, "NET_ADMIN") {
			continue
		}

		checked = append(checked, name)

		if !slices.Equal(service.Entrypoint, []string{"/app/g0efilter-grants"}) {
			t.Errorf("%s: entrypoint = %v, want [/app/g0efilter-grants]", name, service.Entrypoint)
		}

		if hc := service.Healthcheck; hc == nil || (len(hc.Test) == 0 && !hc.Disable) {
			t.Errorf("%s keeps the image's healthcheck, which runs the agent", name)
		}
	}

	slices.Sort(checked)

	if want := []string{"approver", "relay", "setup"}; !slices.Equal(checked, want) {
		t.Errorf("grants services found = %v, want %v", checked, want)
	}
}

func TestPodmanAgentIsHardened(t *testing.T) {
	t.Parallel()

	content, err := os.ReadFile(filepath.Join("..", "..", "examples", "podman", "g0efilter.container"))
	if err != nil {
		t.Fatalf("read Quadlet: %v", err)
	}

	unit := string(content)
	for _, setting := range []string{
		"DropCapability=ALL",
		"AddCapability=NET_ADMIN",
		"NoNewPrivileges=true",
		"ReadOnly=true",
	} {
		if !strings.Contains(unit, setting) {
			t.Errorf("Quadlet does not set %s", setting)
		}
	}
}
