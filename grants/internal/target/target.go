// Package target validates a requested destination and renders it as the grant
// entry the agent applies, using the agent's own grant rules.
package target

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/g0lab/g0efilter/agent/policy"
)

const (
	defaultPort     = 443
	defaultProtocol = "tcp"
	maxPort         = 65535
)

var errInvalidTarget = errors.New("invalid destination")

// Target is one host, port and protocol.
type Target struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

// Parse normalises a destination, defaulting to tcp/443, and refuses anything a
// grant may not name: a wildcard, a pattern, an IP address or a non-ASCII host.
func Parse(host string, port int, protocol string) (Target, error) {
	t := Target{
		Host:     strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."),
		Port:     port,
		Protocol: strings.ToLower(strings.TrimSpace(protocol)),
	}

	if t.Port == 0 {
		t.Port = defaultPort
	}

	if t.Protocol == "" {
		t.Protocol = defaultProtocol
	}

	if t.Port < 1 || t.Port > maxPort {
		return Target{}, fmt.Errorf("%w: port %d", errInvalidTarget, t.Port)
	}

	if t.Protocol != policy.ProtoTCP && t.Protocol != policy.ProtoUDP {
		return Target{}, fmt.Errorf("%w: protocol %q (want tcp or udp)", errInvalidTarget, protocol)
	}

	rule, err := policy.ParseGrantEntry(t.String())
	if err != nil {
		return Target{}, fmt.Errorf("%w: %w", errInvalidTarget, err)
	}

	// The agent's parser accepts a pattern-shaped host; a target must be exactly the name asked for.
	if rule.Pattern != t.Host {
		return Target{}, fmt.Errorf("%w: %q", errInvalidTarget, host)
	}

	return t, nil
}

// String is both what approvers are shown and the grant entry the agent applies,
// tcp/host:port, so an approval means exactly what is enforced.
//
// SECURITY: the agent enforces such an entry only in dns-strict mode with a
// default-deny policy and rejects it elsewhere, so a grant never opens more than
// the protocol and port shown, such as every port by name in https or dns mode.
func (t Target) String() string {
	return t.Protocol + "/" + t.Host + ":" + strconv.Itoa(t.Port)
}
