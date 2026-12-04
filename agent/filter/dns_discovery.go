package filter

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"os"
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
	Port    string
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
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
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
		}
	}

	return cfg, nil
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

// ClusterResolverIPs returns the pod's resolvers; with no DNS proxy the workload dials them directly.
func ClusterResolverIPs() []string {
	if os.Getenv("KUBERNETES_SERVICE_HOST") == "" {
		return nil
	}

	cfg, err := readResolvConf(resolvConfPath)
	if err != nil {
		return nil
	}

	servers := make([]string, 0, len(cfg.Servers))

	for _, server := range cfg.Servers {
		if routableResolver(server) {
			servers = append(servers, server)
		}
	}

	return servers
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

func discoveredUpstreams() []string {
	upstreams, _ := clusterResolvers()
	if len(upstreams) > 0 {
		return upstreams
	}

	return []string{dockerEmbeddedResolver}
}

// Routing only chooses a resolver; cluster names still pass the policy and hardening checks.
func (handler *dnsHandler) upstreamsFor(request *dnsQuery) []string {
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
