// Package approver is the grant approval service: it takes requests from relays,
// asks people to approve them, and serves each workload its signed grant set.
package approver

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/g0lab/g0efilter/agent/policy"
	"go.yaml.in/yaml/v4"
)

// SelfIssuer names the built-in issuer of tokens verified with tokenPublicKeyFile.
const SelfIssuer = "self"

const (
	defaultMaxMinutes      = 15
	maxMaxMinutes          = 24 * 60
	defaultRequestLifetime = 15 * time.Minute
	defaultMaxPending      = 5
	defaultMaxPerHour      = 30
	maxConfigSize          = 1 << 20
	httpsScheme            = "https"
)

//nolint:gochecknoglobals // fixed defaults
var (
	defaultChoices = []int{1, 5, 15}
	defaultPorts   = []string{"tcp/443"}
	workloadName   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	approverPrefix = []string{"email:", "group:", "sub:"}
)

var errConfig = errors.New("invalid approver config")

// Config is the approval service's YAML configuration. Secrets are read from
// the files it names, never held in it.
type Config struct {
	// PublicURL is where approvers and relays reach the service, the issuer of
	// its grant sets and the base of review links.
	PublicURL          string           `yaml:"publicUrl"`
	Listen             string           `yaml:"listen"`
	TLS                *TLSConfig       `yaml:"tls"`
	SigningKeyFile     string           `yaml:"signingKeyFile"`
	TokenPublicKeyFile string           `yaml:"tokenPublicKeyFile"`
	StateFile          string           `yaml:"stateFile"`
	AdminSocket        string           `yaml:"adminSocket"`
	OIDC               *OIDCConfig      `yaml:"oidc"`
	Issuers            []IssuerConfig   `yaml:"issuers"`
	Defaults           Limits           `yaml:"defaults"`
	Never              []string         `yaml:"never"`
	Approvers          []string         `yaml:"approvers"`
	Workloads          []WorkloadConfig `yaml:"workloads"`
	Notify             NotifyConfig     `yaml:"notify"`
}

// TLSConfig serves HTTPS directly; without it the service expects a TLS proxy.
type TLSConfig struct {
	CertFile string `yaml:"certFile"`
	KeyFile  string `yaml:"keyFile"`
}

// OIDCConfig signs approvers in through an OpenID Connect provider.
type OIDCConfig struct {
	Issuer           string   `yaml:"issuer"`
	ClientID         string   `yaml:"clientId"`
	ClientSecretFile string   `yaml:"clientSecretFile"`
	Scopes           []string `yaml:"scopes"`
	GroupsClaim      string   `yaml:"groupsClaim"`
}

// IssuerConfig trusts an issuer of workload identity tokens.
type IssuerConfig struct {
	Name     string `yaml:"name"`
	Issuer   string `yaml:"issuer"`
	Audience string `yaml:"audience"`
	// JWKSURL skips discovery, for issuers that publish keys but no discovery document.
	JWKSURL string `yaml:"jwksUrl"`
	// CAFile and BearerTokenFile reach a private issuer such as a cluster's API server.
	CAFile          string `yaml:"caFile"`
	BearerTokenFile string `yaml:"bearerTokenFile"`
}

// Limits bound what a workload may ask for and how often.
type Limits struct {
	MaxMinutes int      `yaml:"maxMinutes"`
	Choices    []int    `yaml:"choices"`
	Ports      []string `yaml:"ports"`
	// RequestLifetime is how long a request waits for a decision before it expires.
	RequestLifetime string `yaml:"requestLifetime"`
	MaxPending      int    `yaml:"maxPending"`
	MaxPerHour      int    `yaml:"maxPerHour"`

	requestLifetime time.Duration
}

// WorkloadConfig binds a workload name to the identity its relay presents.
type WorkloadConfig struct {
	Name       string            `yaml:"name"`
	Issuer     string            `yaml:"issuer"`
	Subject    string            `yaml:"subject"`
	Claims     map[string]string `yaml:"claims"`
	Approvers  []string          `yaml:"approvers"`
	MaxMinutes int               `yaml:"maxMinutes"`
	Ports      []string          `yaml:"ports"`
}

// NotifyConfig tells approvers about new requests.
type NotifyConfig struct {
	// URLsFile holds whitespace-separated shoutrrr URLs, which embed credentials.
	URLsFile string          `yaml:"urlsFile"`
	Webhooks []WebhookConfig `yaml:"webhooks"`
}

// WebhookConfig posts signed CloudEvents to an integration.
type WebhookConfig struct {
	URL        string `yaml:"url"`
	SecretFile string `yaml:"secretFile"`
}

// LoadConfig reads, defaults and validates a config file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path) //nolint:gosec // an operator-chosen config path
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	if len(data) > maxConfigSize {
		return nil, fmt.Errorf("%w: larger than %d bytes", errConfig, maxConfigSize)
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var cfg Config

	err = dec.Decode(&cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errConfig, err)
	}

	err = cfg.validate()
	if err != nil {
		return nil, err
	}

	return &cfg, nil
}

func (c *Config) validate() error {
	checks := []func() error{
		c.validatePublicURL, c.validateOIDC, c.validateServing,
		func() error { return c.Defaults.normalise(Limits{}) },
		c.validateIssuers, c.validateNever,
		func() error { return validApprovers(c.Approvers) },
		c.validateWorkloads,
	}

	for _, check := range checks {
		err := check()
		if err != nil {
			return err
		}
	}

	return nil
}

func (c *Config) validatePublicURL() error {
	public, err := url.Parse(c.PublicURL)
	if err != nil || public.Host == "" || public.Path != "" && public.Path != "/" {
		return fmt.Errorf("%w: publicUrl %q must be a scheme and host with no path", errConfig, c.PublicURL)
	}

	c.PublicURL = public.Scheme + "://" + public.Host

	if public.Scheme != httpsScheme && (public.Scheme != "http" || !isLoopback(public.Hostname())) {
		return fmt.Errorf("%w: publicUrl must be https (http only on a loopback address)", errConfig)
	}

	return nil
}

func (c *Config) validateOIDC() error {
	if c.OIDC == nil {
		return nil
	}

	// SECURITY: session cookies are Secure and __Host- prefixed, which a browser
	// only keeps over HTTPS; signing in over plain HTTP would expose them.
	if !strings.HasPrefix(c.PublicURL, httpsScheme+"://") {
		return fmt.Errorf("%w: oidc needs an https publicUrl", errConfig)
	}

	if !strings.HasPrefix(c.OIDC.Issuer, httpsScheme+"://") || c.OIDC.ClientID == "" {
		return fmt.Errorf("%w: oidc needs an https issuer and a clientId", errConfig)
	}

	return nil
}

func (c *Config) validateServing() error {
	if c.SigningKeyFile == "" {
		return fmt.Errorf("%w: signingKeyFile is required", errConfig)
	}

	if c.OIDC == nil && c.AdminSocket == "" {
		return fmt.Errorf("%w: set oidc or adminSocket, or nothing can approve a request", errConfig)
	}

	if c.Listen == "" {
		c.Listen = ":8080"
		if c.TLS != nil {
			c.Listen = ":8443"
		}
	}

	return nil
}

func (c *Config) validateNever() error {
	for _, n := range c.Never {
		if !workloadName.MatchString(strings.ToLower(n)) {
			return fmt.Errorf("%w: never entry %q is not a host name", errConfig, n)
		}
	}

	return nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func (c *Config) validateIssuers() error {
	seen := map[string]bool{SelfIssuer: c.TokenPublicKeyFile != ""}

	for _, is := range c.Issuers {
		if is.Name == "" || seen[is.Name] || is.Name == SelfIssuer {
			return fmt.Errorf("%w: issuer name %q is empty, repeated or reserved", errConfig, is.Name)
		}

		err := validIssuer(is)
		if err != nil {
			return err
		}

		seen[is.Name] = true
	}

	for i := range c.Workloads {
		if !seen[c.Workloads[i].Issuer] {
			return fmt.Errorf("%w: workload %s names unknown issuer %q (self needs tokenPublicKeyFile)",
				errConfig, c.Workloads[i].Name, c.Workloads[i].Issuer)
		}
	}

	return nil
}

func validIssuer(is IssuerConfig) error {
	if !strings.HasPrefix(is.Issuer, httpsScheme+"://") || is.Audience == "" {
		return fmt.Errorf("%w: issuer %s needs an https issuer URL and an audience", errConfig, is.Name)
	}

	if is.JWKSURL != "" && !strings.HasPrefix(is.JWKSURL, httpsScheme+"://") {
		return fmt.Errorf("%w: issuer %s jwksUrl must be https", errConfig, is.Name)
	}

	// SECURITY: the bearer token is sent with key fetches, so only to a server
	// proven by a CA the operator named, never to whatever discovery points at.
	if is.BearerTokenFile != "" && is.CAFile == "" {
		return fmt.Errorf("%w: issuer %s bearerTokenFile needs caFile", errConfig, is.Name)
	}

	return nil
}

func (c *Config) validateWorkloads() error {
	if len(c.Workloads) == 0 {
		return fmt.Errorf("%w: no workloads", errConfig)
	}

	names := map[string]bool{}

	for i := range c.Workloads {
		w := &c.Workloads[i]

		if !workloadName.MatchString(w.Name) || names[w.Name] {
			return fmt.Errorf("%w: workload name %q is invalid or repeated", errConfig, w.Name)
		}

		names[w.Name] = true

		err := c.validateWorkload(w)
		if err != nil {
			return err
		}
	}

	return nil
}

func (c *Config) validateWorkload(w *WorkloadConfig) error {
	// SECURITY: without a subject any token from the issuer would act as this workload.
	if w.Subject == "" {
		return fmt.Errorf("%w: workload %s needs a subject", errConfig, w.Name)
	}

	err := validApprovers(w.Approvers)
	if err != nil {
		return err
	}

	if c.OIDC != nil && len(w.Approvers) == 0 && len(c.Approvers) == 0 {
		return fmt.Errorf("%w: workload %s has no approvers", errConfig, w.Name)
	}

	limits := Limits{MaxMinutes: w.MaxMinutes, Ports: w.Ports}

	err = limits.normalise(c.Defaults)
	if err != nil {
		return fmt.Errorf("workload %s: %w", w.Name, err)
	}

	w.MaxMinutes, w.Ports = limits.MaxMinutes, limits.Ports

	return nil
}

func validApprovers(approvers []string) error {
	for _, a := range approvers {
		ok := slices.ContainsFunc(approverPrefix, func(p string) bool {
			return strings.HasPrefix(a, p) && len(a) > len(p)
		})
		if !ok {
			return fmt.Errorf("%w: approver %q needs an email:, group: or sub: prefix", errConfig, a)
		}
	}

	return nil
}

// normalise fills unset limits from base, then from the built-in defaults, and
// checks the result.
func (l *Limits) normalise(base Limits) error {
	l.MaxMinutes = firstSet(l.MaxMinutes, base.MaxMinutes, defaultMaxMinutes)
	l.MaxPending = firstSet(l.MaxPending, base.MaxPending, defaultMaxPending)
	l.MaxPerHour = firstSet(l.MaxPerHour, base.MaxPerHour, defaultMaxPerHour)
	l.Ports = firstList(l.Ports, base.Ports, defaultPorts)
	l.Choices = firstList(l.Choices, base.Choices, defaultChoices)

	err := l.parseLifetime(base)
	if err != nil {
		return err
	}

	if l.MaxMinutes < 1 || l.MaxMinutes > maxMaxMinutes {
		return fmt.Errorf("%w: maxMinutes %d must be 1 to %d", errConfig, l.MaxMinutes, maxMaxMinutes)
	}

	if l.MaxPending < 1 || l.MaxPerHour < 1 {
		return fmt.Errorf("%w: maxPending and maxPerHour must be at least 1", errConfig)
	}

	for _, p := range l.Ports {
		if !validPort(p) {
			return fmt.Errorf("%w: port %q must be tcp/N or udp/N", errConfig, p)
		}
	}

	slices.Sort(l.Choices)
	l.Choices = slices.DeleteFunc(slices.Compact(l.Choices), func(m int) bool { return m < 1 })

	return nil
}

func (l *Limits) parseLifetime(base Limits) error {
	l.requestLifetime = base.requestLifetime

	if l.RequestLifetime != "" {
		lifetime, err := time.ParseDuration(l.RequestLifetime)
		if err != nil || lifetime < time.Minute {
			return fmt.Errorf("%w: requestLifetime %q must be a duration of at least 1m", errConfig, l.RequestLifetime)
		}

		l.requestLifetime = lifetime
	}

	if l.requestLifetime == 0 {
		l.requestLifetime = defaultRequestLifetime
	}

	return nil
}

func firstSet(values ...int) int {
	for _, v := range values {
		if v != 0 {
			return v
		}
	}

	return 0
}

func firstList[T any](lists ...[]T) []T {
	for _, l := range lists {
		if len(l) > 0 {
			return slices.Clone(l)
		}
	}

	return nil
}

func validPort(p string) bool {
	proto, port, ok := strings.Cut(p, "/")
	if !ok || proto != policy.ProtoTCP && proto != policy.ProtoUDP {
		return false
	}

	n, err := strconv.Atoi(port)

	return err == nil && n >= 1 && n <= 65535
}

// workload returns the named workload's config.
func (c *Config) workload(name string) (*WorkloadConfig, bool) {
	for i := range c.Workloads {
		if c.Workloads[i].Name == name {
			return &c.Workloads[i], true
		}
	}

	return nil, false
}

// choices are the grant lengths offered for w, never above its maximum.
func (c *Config) choices(w *WorkloadConfig) []int {
	out := slices.DeleteFunc(slices.Clone(c.Defaults.Choices), func(m int) bool { return m > w.MaxMinutes })
	if len(out) == 0 {
		out = []int{w.MaxMinutes}
	}

	return out
}

// approversFor lists who may decide w's requests.
func (c *Config) approversFor(w *WorkloadConfig) []string {
	if len(w.Approvers) > 0 {
		return w.Approvers
	}

	return c.Approvers
}
