//nolint:testpackage // Need access to internal implementation details
package filter

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

// A host stub resolver would forward DNS into the pod's own empty namespace, breaking every lookup.
func TestLoopbackNameserversAreNotUsedAsUpstreams(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		server string
		want   bool
	}{
		"cluster dns":      {server: "10.96.0.10", want: true},
		"ipv6 cluster dns": {server: "fd00::10", want: true},
		"systemd-resolved": {server: "127.0.0.53", want: false},
		"docker embedded":  {server: "127.0.0.11", want: false},
		"ipv6 loopback":    {server: "::1", want: false},
		"unspecified":      {server: "0.0.0.0", want: false},
		"not an address":   {server: "nameserver", want: false},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := routableResolver(tc.server); got != tc.want {
				t.Errorf("routableResolver(%q) = %v, want %v", tc.server, got, tc.want)
			}
		})
	}
}

func TestResolverAddressesKeepOnlyRoutableServersAndCarryThePort(t *testing.T) {
	t.Parallel()

	cfg := &resolvConf{Servers: []string{"127.0.0.53", "10.96.0.10", "fd00::10"}, Search: nil, Port: "53"}

	got := resolverAddresses(cfg)
	want := []string{"10.96.0.10:53", "[fd00::10]:53"}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("resolverAddresses() = %v, want %v", got, want)
	}
}

func TestResolverAddressesAreEmptyWhenEveryNameserverIsLoopback(t *testing.T) {
	t.Parallel()

	cfg := &resolvConf{Servers: []string{"127.0.0.53"}, Search: nil, Port: "53"}

	if got := resolverAddresses(cfg); len(got) != 0 {
		t.Errorf("resolverAddresses() = %v, want empty so the caller can fall back", got)
	}
}

// The cluster domain comes from the search list, so a custom domain still routes to cluster DNS.
func TestClusterSuffixesLearnTheClusterDomainFromTheSearchList(t *testing.T) {
	t.Parallel()

	search := []string{"tenant-a.svc.example.internal.", "svc.example.internal.", "example.internal."}

	got := clusterSuffixes(search)

	if !slices.Contains(got, "example.internal") {
		t.Errorf("clusterSuffixes(%v) = %v, want it to include example.internal", search, got)
	}

	for _, base := range []string{"cluster.local", "svc", "in-addr.arpa", "ip6.arpa"} {
		if !slices.Contains(got, base) {
			t.Errorf("clusterSuffixes() dropped the built-in suffix %q: %v", base, got)
		}
	}
}

func TestClusterSuffixesDoNotRepeatTheDefaultDomain(t *testing.T) {
	t.Parallel()

	got := clusterSuffixes([]string{"svc.cluster.local.", "cluster.local."})

	count := 0

	for _, suffix := range got {
		if suffix == "cluster.local" {
			count++
		}
	}

	if count != 1 {
		t.Errorf("cluster.local appears %d times in %v, want once", count, got)
	}
}

func discoveryHandler() *dnsHandler {
	return &dnsHandler{
		upstreams:        []string{"1.1.1.1:53"},
		clusterUpstreams: []string{"10.96.0.10:53"},
		clusterSuffixes:  []string{"cluster.local", "svc", "in-addr.arpa", "ip6.arpa"},
	}
}

func TestClusterNamesResolveThroughTheClusterResolver(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		qname string
		want  []string
	}{
		"service name":      {qname: "api.tenant-a.svc.cluster.local.", want: []string{"10.96.0.10:53"}},
		"the domain itself": {qname: "cluster.local.", want: []string{"10.96.0.10:53"}},
		"reverse lookup":    {qname: "10.0.96.10.in-addr.arpa.", want: []string{"10.96.0.10:53"}},
		"ipv6 reverse":      {qname: "1.0.0.0.ip6.arpa.", want: []string{"10.96.0.10:53"}},
		"external name":     {qname: "api.example.com.", want: []string{"1.1.1.1:53"}},
		"suffix lookalike":  {qname: "notcluster.local.", want: []string{"1.1.1.1:53"}},
		"case insensitive":  {qname: "API.TENANT-A.SVC.CLUSTER.LOCAL.", want: []string{"10.96.0.10:53"}},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := discoveryHandler().upstreamsFor(newQuery(t, tc.qname, typeA), workload)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("upstreamsFor(%q) = %v, want %v", tc.qname, got, tc.want)
			}
		})
	}
}

func TestUpstreamsForFallsBackWhenThereIsNoClusterResolver(t *testing.T) {
	t.Parallel()

	handler := discoveryHandler()
	handler.clusterUpstreams = nil

	got := handler.upstreamsFor(newQuery(t, "api.tenant-a.svc.cluster.local.", typeA), workload)
	if !reflect.DeepEqual(got, []string{"1.1.1.1:53"}) {
		t.Errorf("upstreamsFor() = %v, want the configured upstreams", got)
	}
}

// Splitting on the question only makes sense for a query that has one.
func TestUpstreamsForIgnoresAQueryWithNoQuestion(t *testing.T) {
	t.Parallel()

	got := discoveryHandler().upstreamsFor(&dnsQuery{question: nil, opt: nil, id: 1, flags: 0}, workload)
	if !reflect.DeepEqual(got, []string{"1.1.1.1:53"}) {
		t.Errorf("upstreamsFor() = %v, want the configured upstreams", got)
	}
}

// resolv.conf reads as miekg/dns read it: nameservers in order, and the last
// domain or search line wins.
func TestResolvConfReadsNameserversAndTheLastSearchLine(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "resolv.conf")

	err := os.WriteFile(path, []byte(`# made-up pod resolver
nameserver 10.96.0.10
nameserver
search tenant-a.svc.cluster.local svc.cluster.local cluster.local
options ndots:5
nameserver fd00::10 # trailing comment
domain example.internal
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := readResolvConf(path)
	if err != nil {
		t.Fatalf("readResolvConf: %v", err)
	}

	if want := []string{"10.96.0.10", "fd00::10"}; !reflect.DeepEqual(cfg.Servers, want) {
		t.Errorf("servers = %v, want %v", cfg.Servers, want)
	}

	if want := []string{"example.internal"}; !reflect.DeepEqual(cfg.Search, want) {
		t.Errorf("search = %v, want %v", cfg.Search, want)
	}

	if cfg.Port != "53" {
		t.Errorf("port = %q, want 53", cfg.Port)
	}

	_, err = readResolvConf(filepath.Join(t.TempDir(), "missing"))
	if err == nil {
		t.Error("a missing resolv.conf must be an error, so discovery falls back")
	}
}

func TestDiscoveryIsSkippedOutsideKubernetes(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	if got := discoveredUpstreams(); !reflect.DeepEqual(got, []string{dockerEmbeddedResolver}) {
		t.Errorf("discoveredUpstreams() = %v, want the Docker embedded resolver", got)
	}
}

// dockerResolvConf is the resolv.conf Docker writes when its embedded resolver forwards to ext.
func dockerResolvConf(ext string) string {
	return "# Generated by Docker Engine.\nnameserver 127.0.0.11\noptions ndots:0\n\n" +
		"# Based on host file: '/etc/resolv.conf' (internal resolver)\n# ExtServers: " + ext + "\n# Overrides: []\n"
}

func writeResolvConf(t *testing.T, conf string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "resolv.conf")

	err := os.WriteFile(path, []byte(conf), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return path
}

// Docker's embedded resolver queries a plain upstream from the container's own
// namespace, where the filter sees it; a host(...) one goes via the host's.
func TestOutsideKubernetesTheDirectResolversAreDockersNamespaceUpstreams(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		conf string
		want []string
	}{
		"a plain upstream": {dockerResolvConf("[192.0.2.53]"), []string{"192.0.2.53"}},
		"several, host stub skipped": {
			dockerResolvConf("[192.0.2.53 host(127.0.0.53) 2001:db8::53]"), []string{"192.0.2.53", "2001:db8::53"},
		},
		"only the host stub":        {dockerResolvConf("[host(127.0.0.53)]"), nil},
		"a loopback or junk entry":  {dockerResolvConf("[127.0.0.1 resolver.example]"), nil},
		"not Docker's internal one": {"nameserver 192.0.2.53\n", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := directResolvers(writeResolvConf(t, tc.conf), false); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("directResolvers = %v, want %v", got, tc.want)
			}
		})
	}
}

// On Kubernetes the pod's own nameservers are the direct resolvers, as before.
func TestOnKubernetesTheDirectResolversAreThePodsNameservers(t *testing.T) {
	t.Parallel()

	path := writeResolvConf(t, "nameserver 10.96.0.10\nnameserver 127.0.0.1\n# ExtServers: [192.0.2.53]\n")

	if got := directResolvers(path, true); !reflect.DeepEqual(got, []string{"10.96.0.10"}) {
		t.Errorf("directResolvers = %v, want only the routable pod nameserver", got)
	}
}

func TestNamespaceUpstreamsAreDockersPlainUpstreamsOffKubernetes(t *testing.T) {
	t.Parallel()

	path := writeResolvConf(t, dockerResolvConf("[192.0.2.53 host(127.0.0.53) 2001:db8::53]"))

	want := []string{"192.0.2.53:53", "[2001:db8::53]:53"}
	if got := namespaceUpstreams(path, false); !reflect.DeepEqual(got, want) {
		t.Errorf("namespaceUpstreams = %v, want %v", got, want)
	}

	if got := namespaceUpstreams(path, true); got != nil {
		t.Errorf("namespaceUpstreams on Kubernetes = %v, want none", got)
	}

	if got := namespaceUpstreams(filepath.Join(t.TempDir(), "missing"), false); got != nil {
		t.Errorf("namespaceUpstreams without resolv.conf = %v, want none", got)
	}
}

// SECURITY: Docker's resolver forwards from the namespace through the proxy, so sending
// that back to 127.0.0.11 would loop; the workload's own queries must still reach it.
func TestQueriesFromOutsideLoopbackSkipDockersResolverWhileItForwardsFromTheNamespace(t *testing.T) {
	t.Parallel()

	docker := []string{dockerEmbeddedResolver}
	namespace := []string{"192.0.2.53:53"}
	configured := []string{"198.51.100.53:53"}

	for name, tc := range map[string]struct {
		upstreams []string
		source    string
		want      []string
	}{
		"the workload over loopback":          {docker, "127.0.0.1", docker},
		"the workload over IPv6 loopback":     {docker, "::1", docker},
		"a mapped loopback source":            {docker, "::ffff:127.0.0.1", docker},
		"Docker's forward from the namespace": {docker, "172.18.0.3", namespace},
		"an IPv6 namespace source":            {docker, "2001:db8::3", namespace},
		"upstreams that are not Docker's":     {configured, "172.18.0.3", configured},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			handler := &dnsHandler{upstreams: tc.upstreams, namespaceUpstreams: namespace}

			got := handler.upstreamsFor(newQuery(t, "probe.example.com.", typeA), tc.source)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("upstreamsFor(from %s) = %v, want %v", tc.source, got, tc.want)
			}
		})
	}
}

// A pod tries a short name under each search domain first; only an expansion of a
// name the policy allows, as it is or under another search domain, gets NXDOMAIN.
func TestOnlyASearchExpansionOfAnAllowedNameIsAnsweredNXDOMAIN(t *testing.T) {
	t.Parallel()

	handler := &dnsHandler{search: []string{"web.svc.cluster.local", "svc.cluster.local", "cluster.local"}}
	allow := patternRules([]string{"probe.example.com", "api.other.svc.cluster.local"}).load().allow

	for qname, want := range map[string]bool{
		"probe.example.com.web.svc.cluster.local":  true,
		"PROBE.example.com.cluster.local":          true,
		"api.other.web.svc.cluster.local":          true,
		"denied.example.com.web.svc.cluster.local": false,
		"probe.example.com":                        false,
		"web.svc.cluster.local":                    false,
	} {
		if got := handler.expandsAnAllowedName(qname, allow); got != want {
			t.Errorf("expandsAnAllowedName(%q) = %t, want %t", qname, got, want)
		}
	}

	if (&dnsHandler{}).expandsAnAllowedName("probe.example.com.cluster.local", allow) {
		t.Error("with no search list nothing is an expansion")
	}
}
