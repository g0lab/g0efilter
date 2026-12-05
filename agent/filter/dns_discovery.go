package filter

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
)

const (
	dockerEmbeddedResolver = "127.0.0.11:53"
	resolvConfPath         = "/etc/resolv.conf"
	resolvConfPort         = "53"
)

// resolvConf is what the proxy reads from resolv.conf: its nameservers and search list.
type resolvConf struct {
	Servers []string
	Search  []string
	// DockerUpstreams are what Docker's embedded resolver forwards to from this network
	// namespace, from the "# ExtServers:" line Docker writes.
	DockerUpstreams []string
	Port            string
}

// readResolvConf parses resolv.conf as miekg/dns's ClientConfigFromFile did: the
// nameservers in order, the last domain or search line as the search list.
func readResolvConf(path string) (*resolvConf, error) {
	file, err := os.Open(path) //nolint:gosec // a fixed system path, or a test file
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}

	defer func() { _ = file.Close() }()

	cfg := &resolvConf{Servers: []string{}, Search: []string{}, Port: resolvConfPort}

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		cfg.readLine(strings.Fields(scanner.Text()))
	}

	return cfg, nil
}

func (cfg *resolvConf) readLine(fields []string) {
	if len(fields) == 0 {
		return
	}

	switch fields[0] {
	case "nameserver":
		if len(fields) > 1 {
			cfg.Servers = append(cfg.Servers, fields[1])
		}
	case "domain":
		cfg.Search = append([]string{}, fields[1:min(len(fields), 2)]...)
	case "search":
		cfg.Search = append([]string{}, fields[1:]...)
	case "#":
		if len(fields) > 2 && fields[1] == "ExtServers:" {
			cfg.DockerUpstreams = dockerUpstreams(fields[2:])
		}
	}
}

func clusterResolvers() ([]string, []string) {
	if os.Getenv("KUBERNETES_SERVICE_HOST") == "" {
		return nil, nil
	}

	cfg, err := readResolvConf(resolvConfPath)
	if err != nil {
		return nil, nil
	}

	return resolverAddresses(cfg), clusterSuffixes(cfg.Search)
}

// ClusterResolverIPs returns the resolvers a workload's lookups reach directly when no
// DNS proxy runs: the pod's on Kubernetes, and under Docker the upstreams its embedded
// resolver queries from this network namespace.
func ClusterResolverIPs() []string {
	return directResolvers(resolvConfPath, os.Getenv("KUBERNETES_SERVICE_HOST") != "")
}

func directResolvers(path string, kubernetes bool) []string {
	cfg, err := readResolvConf(path)
	if err != nil {
		return nil
	}

	if !kubernetes {
		return cfg.DockerUpstreams
	}

	servers := make([]string, 0, len(cfg.Servers))

	for _, server := range cfg.Servers {
		if routableResolver(server) {
			servers = append(servers, server)
		}
	}

	return servers
}

// dockerUpstreams keeps the plain addresses in Docker's ExtServers list, "[a host(b)]":
// Docker queries a host(...) one from the host's namespace, out of the filter's path.
func dockerUpstreams(fields []string) []string {
	var upstreams []string

	for _, field := range fields {
		entry := strings.Trim(field, "[]")
		if routableResolver(entry) {
			upstreams = append(upstreams, netip.MustParseAddr(entry).String())
		}
	}

	return upstreams
}

// routableResolver drops loopback nameservers, which would forward into the pod's own namespace.
func routableResolver(server string) bool {
	addr, err := netip.ParseAddr(server)
	if err != nil {
		return false
	}

	return !addr.IsLoopback() && !addr.IsUnspecified()
}

func resolverAddresses(cfg *resolvConf) []string {
	upstreams := make([]string, 0, len(cfg.Servers))

	for _, server := range cfg.Servers {
		if routableResolver(server) {
			upstreams = append(upstreams, net.JoinHostPort(server, cfg.Port))
		}
	}

	return upstreams
}

func clusterSuffixes(search []string) []string {
	suffixes := []string{"cluster.local", "svc", "in-addr.arpa", "ip6.arpa"}
	seen := map[string]struct{}{}

	for _, suffix := range suffixes {
		seen[suffix] = struct{}{}
	}

	for _, domain := range search {
		domain = strings.TrimSuffix(strings.ToLower(domain), ".")
		if !strings.HasPrefix(domain, "svc.") {
			continue
		}

		domain = strings.TrimPrefix(domain, "svc.")
		if _, ok := seen[domain]; ok {
			continue
		}

		seen[domain] = struct{}{}
		suffixes = append(suffixes, domain)
	}

	return suffixes
}

// namespaceUpstreams are, as host:port, where Docker's embedded resolver forwards from
// this namespace; nil on Kubernetes.
func namespaceUpstreams(path string, kubernetes bool) []string {
	if kubernetes {
		return nil
	}

	cfg, err := readResolvConf(path)
	if err != nil {
		return nil
	}

	addrs := make([]string, 0, len(cfg.DockerUpstreams))

	for _, ip := range cfg.DockerUpstreams {
		addrs = append(addrs, net.JoinHostPort(ip, resolvConfPort))
	}

	return addrs
}

// routesNamespaceQueries reports whether queries from outside loopback skip Docker's resolver.
func (handler *dnsHandler) routesNamespaceQueries() bool {
	return len(handler.namespaceUpstreams) > 0 && slices.Contains(handler.upstreams, dockerEmbeddedResolver)
}

func outsideLoopback(source string) bool {
	addr, err := netip.ParseAddr(source)

	return err == nil && !addr.Unmap().IsLoopback()
}

func discoveredUpstreams() []string {
	upstreams, _ := clusterResolvers()
	if len(upstreams) > 0 {
		return upstreams
	}

	return []string{dockerEmbeddedResolver}
}

// SECURITY: while Docker's embedded resolver forwards from this namespace, a query from
// outside loopback may be its forward of one the proxy sent it: asking 127.0.0.11 again
// would loop, so it goes where Docker would have sent it. A workload's queries to
// 127.0.0.11 come from loopback and keep it, so Docker's own names still resolve.
// Routing only chooses a resolver; every name still passes the policy and hardening checks.
func (handler *dnsHandler) upstreamsFor(request *dnsQuery, source string) []string {
	if outsideLoopback(source) && handler.routesNamespaceQueries() {
		return handler.namespaceUpstreams
	}

	if request.question == nil || len(handler.clusterUpstreams) == 0 {
		return handler.upstreams
	}

	name := strings.TrimSuffix(strings.ToLower(request.question.name), ".")

	for _, suffix := range handler.clusterSuffixes {
		if name == suffix || strings.HasSuffix(name, "."+suffix) {
			return handler.clusterUpstreams
		}
	}

	return handler.upstreams
}

// clusterSearch is the pod's search list, lowercase without trailing dots.
func clusterSearch() []string {
	if os.Getenv("KUBERNETES_SERVICE_HOST") == "" {
		return nil
	}

	cfg, err := readResolvConf(resolvConfPath)
	if err != nil {
		return nil
	}

	search := make([]string, 0, len(cfg.Search))

	for _, domain := range cfg.Search {
		if domain = strings.TrimSuffix(strings.ToLower(domain), "."); domain != "" {
			search = append(search, domain)
		}
	}

	return search
}

// SECURITY: a pod's resolver tries a short name under each search domain before
// the name itself (ndots:5), stopping at the first answer, so the sinkhole would end
// the walk before it reached the allowed form. An expansion of a name the policy
// allows under another search domain, or as it is, gets NXDOMAIN instead: decided
// here, never forwarded, so it opens nothing and carries nothing out.
func (handler *dnsHandler) expandsAnAllowedName(qname string, allow *hostMatcher) bool {
	name := strings.ToLower(qname)

	for _, domain := range handler.search {
		short, ok := strings.CutSuffix(name, "."+domain)
		if !ok || short == "" {
			continue
		}

		if hostPermittedBy(short, allow, handler.opts) {
			return true
		}

		for _, other := range handler.search {
			if other != domain && hostPermittedBy(short+"."+other, allow, handler.opts) {
				return true
			}
		}
	}

	return false
}
