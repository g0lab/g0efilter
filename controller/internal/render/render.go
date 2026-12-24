// Package render turns EgressPolicy rules into the policy document the g0efilter
// agent reads.
//
// The agent's allowlist is flat: entries are `[proto/]host[:port]` strings. A rule
// with ports therefore expands to one entry per peer and port, and a rule without
// ports renders one unconstrained entry per peer.
package render

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/g0lab/g0efilter/agent/policy"
	"github.com/g0lab/g0efilter/controller/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

var (
	// ErrEmptyPeer means a peer set neither domains nor networks, so the rule could
	// not express a destination.
	ErrEmptyPeer = errors.New("peer must set domainNames or networks")

	// ErrInvalidNetwork means an entry is not a usable IP or CIDR.
	ErrInvalidNetwork = errors.New("invalid network")

	// ErrInvalidDomain means an entry would not match as a domain, or would widen
	// the policy beyond what was written.
	ErrInvalidDomain = errors.New("invalid domain name")

	// ErrInvalidPort means a port or protocol constraint is out of range.
	ErrInvalidPort = errors.New("invalid port")

	// ErrUnsupportedConstraint means the selected filter mode cannot enforce a
	// rule's protocol and port without widening it.
	ErrUnsupportedConstraint = errors.New("port constraint is not supported by the filter mode")
)

// Policy is the document the agent loads from its policy ConfigMap.
type Policy struct {
	Domains  []string
	Networks []string
}

// DocumentFor keeps datapath settings and rules in one projected-file snapshot. It
// refuses the upstreams the agent would, with the agent's own check.
func (p Policy) DocumentFor(spec v1alpha1.SidecarSpec) (string, error) {
	err := policy.ValidateDNSUpstreams(spec.DNS.Upstreams)
	if err != nil {
		return "", fmt.Errorf("sidecar: %w", err)
	}

	runtime := struct {
		Mode         string   `json:"mode"`
		Enforcement  string   `json:"enforcement"`
		DNSUpstreams []string `json:"dnsUpstreams"`
		DNSHardening *bool    `json:"dnsHardening"`
		DNSRateQPS   int32    `json:"dnsRateQps"`
		DNSRateBurst int32    `json:"dnsRateBurst"`
	}{Mode: spec.Mode, Enforcement: spec.Enforcement, DNSUpstreams: spec.DNS.Upstreams, DNSHardening: spec.DNS.Hardening}
	if spec.DNS.RateQPS != nil {
		runtime.DNSRateQPS = *spec.DNS.RateQPS
	}

	if spec.DNS.RateBurst != nil {
		runtime.DNSRateBurst = *spec.DNS.RateBurst
	}

	data, err := json.Marshal(runtime)
	if err != nil {
		return "", fmt.Errorf("render runtime settings: %w", err)
	}

	return p.Document() + "runtime: " + string(data) + "\n", nil
}

// Empty reports whether the policy allows nothing.
func (p Policy) Empty() bool { return len(p.Domains) == 0 && len(p.Networks) == 0 }

// Rules renders the union of every rule set into one policy. Sets are merged
// additively, which is what makes a ClusterEgressPolicy a baseline a namespaced
// policy can extend but not narrow.
func Rules(sets ...[]v1alpha1.EgressRule) (Policy, error) {
	domains := newOrderedSet()
	networks := newOrderedSet()

	for _, rules := range sets {
		for i, rule := range rules {
			err := renderRule(rule, domains, networks)
			if err != nil {
				return Policy{}, fmt.Errorf("rule %s: %w", ruleLabel(rule, i), err)
			}
		}
	}

	return Policy{Domains: domains.sorted(), Networks: networks.sorted()}, nil
}

// RulesForMode renders rules only when the selected agent mode can enforce all
// of their port constraints.
func RulesForMode(mode string, sets ...[]v1alpha1.EgressRule) (Policy, error) {
	if mode == "" {
		mode = "https"
	}

	for _, rules := range sets {
		for i, rule := range rules {
			err := validateRuleMode(mode, rule, i)
			if err != nil {
				return Policy{}, err
			}
		}
	}

	return Rules(sets...)
}

func validateRuleMode(mode string, rule v1alpha1.EgressRule, index int) error {
	if len(rule.Ports) == 0 {
		return nil
	}

	for _, peer := range rule.To {
		if len(peer.DomainNames) > 0 && mode != "dns-strict" {
			return fmt.Errorf("rule %s: %w: domain ports require dns-strict, got %s",
				ruleLabel(rule, index), ErrUnsupportedConstraint, mode)
		}

		if len(peer.Networks) > 0 && mode != "https" && mode != "dns-strict" {
			return fmt.Errorf("rule %s: %w: network ports require https or dns-strict, got %s",
				ruleLabel(rule, index), ErrUnsupportedConstraint, mode)
		}
	}

	return nil
}

// ClusterRules returns the rules from cluster policies that select a namespace.
func ClusterRules(
	namespaceLabels map[string]string,
	policies []v1alpha1.ClusterEgressPolicy,
) ([]v1alpha1.EgressRule, error) {
	rules, _, err := ClusterBaselines(namespaceLabels, policies)

	return rules, err
}

// ClusterBaselines returns the selecting cluster policies' rules and a revision
// identifying them by UID and generation, so a caller selects once for both.
func ClusterBaselines(
	namespaceLabels map[string]string,
	policies []v1alpha1.ClusterEgressPolicy,
) ([]v1alpha1.EgressRule, string, error) {
	matched, err := selectingCluster(namespaceLabels, policies)
	if err != nil {
		return nil, "", err
	}

	var rules []v1alpha1.EgressRule

	parts := make([]string, 0, len(matched))

	for _, policy := range matched {
		rules = append(rules, policy.Spec.Egress...)
		parts = append(parts, fmt.Sprintf("%s/%s:%d", policy.Name, policy.UID, policy.Generation))
	}

	// An empty selection still hashes, so a recorded revision is never the empty
	// string a reconciler that predates the field leaves behind.
	revision := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(parts, "\n"))))

	return rules, revision, nil
}

// NoBaselines is the revision of a selection no ClusterEgressPolicy matched.
func NoBaselines() string {
	return fmt.Sprintf("%x", sha256.Sum256(nil))
}

// selectingCluster returns the matching cluster policies in a stable order, so
// neither the rendered document nor the revision churns.
func selectingCluster(
	namespaceLabels map[string]string,
	policies []v1alpha1.ClusterEgressPolicy,
) ([]v1alpha1.ClusterEgressPolicy, error) {
	matched := make([]v1alpha1.ClusterEgressPolicy, 0, len(policies))

	for _, policy := range policies {
		selector, err := metav1.LabelSelectorAsSelector(&policy.Spec.NamespaceSelector)
		if err != nil {
			return nil, fmt.Errorf("cluster policy %s: %w", policy.Name, err)
		}

		if selector.Matches(labels.Set(namespaceLabels)) {
			matched = append(matched, policy)
		}
	}

	sort.Slice(matched, func(i, j int) bool { return matched[i].Name < matched[j].Name })

	return matched, nil
}

func ruleLabel(rule v1alpha1.EgressRule, index int) string {
	if rule.Name != "" {
		return fmt.Sprintf("%q", rule.Name)
	}

	return fmt.Sprintf("#%d", index)
}

func renderRule(rule v1alpha1.EgressRule, domains, networks *orderedSet) error {
	constraints, err := portConstraints(rule.Ports)
	if err != nil {
		return err
	}

	for _, peer := range rule.To {
		if len(peer.DomainNames) == 0 && len(peer.Networks) == 0 {
			return ErrEmptyPeer
		}

		for _, domain := range peer.DomainNames {
			err = addEntries(domains, domain, constraints, domainEntries())
			if err != nil {
				return err
			}
		}

		for _, network := range peer.Networks {
			err = addEntries(networks, network, constraints, networkEntries())
			if err != nil {
				return err
			}
		}
	}

	return nil
}

// portConstraint is one protocol and port; the zero value constrains nothing.
type portConstraint struct {
	proto string
	port  int
}

// entryKind reads a rendered entry back with the agent's own policy parser, so the
// controller never renders an entry the agent would refuse or read differently.
type entryKind struct {
	invalid  error
	noun     string
	check    func(string) error
	parse    func(string) (string, portConstraint, error)
	brackets bool
}

func domainEntries() entryKind {
	return entryKind{
		invalid: ErrInvalidDomain, noun: "domain", check: checkDomain, parse: parseDomainEntry, brackets: false,
	}
}

func networkEntries() entryKind {
	return entryKind{
		invalid: ErrInvalidNetwork, noun: "address or CIDR", check: nil, parse: parseNetworkEntry, brackets: true,
	}
}

func parseDomainEntry(rendered string) (string, portConstraint, error) {
	rule, err := policy.ParseDomainRule(rendered)
	if err != nil {
		return "", portConstraint{}, fmt.Errorf("agent refuses %q: %w", rendered, err)
	}

	return rule.Pattern, portConstraint{proto: rule.Proto, port: rule.Port}, nil
}

func parseNetworkEntry(rendered string) (string, portConstraint, error) {
	rule, err := policy.ParseIPPortRule(rendered)
	if err != nil {
		return "", portConstraint{}, fmt.Errorf("agent refuses %q: %w", rendered, err)
	}

	return rule.Addr, portConstraint{proto: rule.Proto, port: rule.Port}, nil
}

// addEntries writes one allowlist entry per port constraint, or a single
// unconstrained entry when the rule names no ports.
func addEntries(into *orderedSet, host string, constraints []portConstraint, kind entryKind) error {
	host = strings.TrimSpace(host)

	if kind.check != nil {
		err := kind.check(host)
		if err != nil {
			return err
		}
	}

	if len(constraints) == 0 {
		constraints = []portConstraint{{proto: "", port: 0}}
	}

	for _, want := range constraints {
		rendered := entry(host, want, kind.brackets)

		target, got, err := kind.parse(rendered)
		if err != nil {
			return fmt.Errorf("%w: %w", kind.invalid, err)
		}

		// SECURITY: the agent must enforce exactly the host and port the rule names. A
		// port or protocol inside the host would change what it enforces.
		if target != host || got != want {
			return fmt.Errorf("%w: %q must be the %s alone; put ports and protocols under ports",
				kind.invalid, host, kind.noun)
		}

		into.add(rendered)
	}

	return nil
}

// entry formats "proto/host:port". An address with a colon, IPv6 or IPv4-mapped, is
// bracketed so the agent does not read the port as part of it.
func entry(host string, constraint portConstraint, brackets bool) string {
	if constraint.port == 0 {
		return host
	}

	if brackets && strings.Contains(host, ":") {
		host = "[" + host + "]"
	}

	return fmt.Sprintf("%s/%s:%d", constraint.proto, host, constraint.port)
}

// portConstraints renders each port once; the rendered entries are sorted later,
// so a spec change that only reorders ports does not rewrite the ConfigMap.
func portConstraints(ports []v1alpha1.EgressPort) ([]portConstraint, error) {
	if len(ports) == 0 {
		return nil, nil
	}

	seen := make(map[portConstraint]bool, len(ports))
	constraints := make([]portConstraint, 0, len(ports))

	for _, port := range ports {
		if port.Port < 1 || port.Port > 65535 {
			return nil, fmt.Errorf("%w: %d", ErrInvalidPort, port.Port)
		}

		proto := strings.ToLower(strings.TrimSpace(port.Protocol))
		if proto == "" {
			proto = "tcp"
		}

		if proto != "tcp" && proto != "udp" {
			return nil, fmt.Errorf("%w: protocol %q", ErrInvalidPort, port.Protocol)
		}

		constraint := portConstraint{proto: proto, port: int(port.Port)}
		if !seen[constraint] {
			seen[constraint] = true
			constraints = append(constraints, constraint)
		}
	}

	return constraints, nil
}

// checkDomain refuses what the agent would accept but the controller must not render:
// whitespace, which the agent trims or reads into a regex, or what would break YAML.
func checkDomain(value string) error {
	if strings.ContainsAny(value, " \t\n") {
		return fmt.Errorf("%w: %q contains whitespace", ErrInvalidDomain, value)
	}

	return checkRenderable(value)
}

// checkRenderable rejects values that would break the YAML the domain is written
// into. Invalid UTF-8, a control byte or a separator makes the whole document
// unparseable, dropping every other rule with it.
func checkRenderable(value string) error {
	if !utf8.ValidString(value) {
		return fmt.Errorf("%w: %q is not valid UTF-8", ErrInvalidDomain, value)
	}

	for _, r := range value {
		if !unicode.IsPrint(r) {
			return fmt.Errorf("%w: %q contains a non-printable character", ErrInvalidDomain, value)
		}
	}

	return nil
}

// orderedSet deduplicates while producing deterministic output.
type orderedSet struct {
	seen map[string]struct{}
}

func newOrderedSet() *orderedSet {
	return &orderedSet{seen: make(map[string]struct{})}
}

func (s *orderedSet) add(value string) {
	s.seen[value] = struct{}{}
}

func (s *orderedSet) sorted() []string {
	if len(s.seen) == 0 {
		return nil
	}

	out := make([]string, 0, len(s.seen))
	for value := range s.seen {
		out = append(out, value)
	}

	sort.Strings(out)

	return out
}

// Document renders the policy as the YAML the agent's policy ConfigMap holds.
// Output is deterministic so an unchanged spec never rewrites the ConfigMap and
// never triggers a pointless reload in every filtered pod.
func (p Policy) Document() string {
	var b strings.Builder

	b.WriteString("# Rendered by the g0efilter controller. Do not edit.\n")
	b.WriteString("allowlist:\n")

	writeList(&b, "ips", p.Networks)
	writeList(&b, "domains", p.Domains)

	return b.String()
}

func writeList(b *strings.Builder, field string, values []string) {
	if len(values) == 0 {
		fmt.Fprintf(b, "  %s: []\n", field)

		return
	}

	fmt.Fprintf(b, "  %s:\n", field)

	for _, value := range values {
		// A quote in a regex pattern would otherwise close the scalar and make the
		// whole document unparseable, dropping every rule the policy carries.
		fmt.Fprintf(b, "    - '%s'\n", strings.ReplaceAll(value, "'", "''"))
	}
}
