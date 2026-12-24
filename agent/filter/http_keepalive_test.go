//nolint:testpackage // drives the unexported forwarding path
package filter

import (
	"context"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/agent/policy"
)

// onRead runs a step when the stream reaches it, then yields nothing.
type onRead func()

func (f onRead) Read([]byte) (int, error) {
	f()

	return 0, io.EOF
}

// The first request on each connection was admitted under rules that allow both hosts.
func TestALaterRequestMeetsThePolicyInForceWhenItArrives(t *testing.T) {
	t.Parallel()

	both := []policy.DomainRule{{Pattern: "a.example.com"}, {Pattern: "b.example.com"}}

	for name, tc := range map[string]struct {
		change func(rules *Rules, replace func())
		want   []string
	}{
		"nothing changed": {
			change: func(*Rules, func()) {},
			want:   []string{"a.example.com", "b.example.com"},
		},
		"its entry was removed": {
			change: func(r *Rules, _ func()) { r.Set(both[:1], nil) },
			want:   []string{"a.example.com"},
		},
		"its grant lapsed": {
			change: func(r *Rules, _ func()) {
				r.Set(both[:1], []policy.Grant{grant("tcp/b.example.com:80", time.Now().Add(-time.Second))})
			},
			want: []string{"a.example.com"},
		},
		"another policy replaced the proxy": {
			change: func(_ *Rules, replace func()) { replace() },
			want:   []string{"a.example.com"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, replace := context.WithCancel(t.Context())
			defer replace()

			rules := NewRules(both, nil)
			opts := Options{current: currentRules(ctx, rules)}
			requests := io.MultiReader(
				strings.NewReader("GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n"),
				onRead(func() { tc.change(rules, replace) }),
				strings.NewReader("GET / HTTP/1.1\r\nHost: b.example.com\r\n\r\n"))

			got := runForwardHTTPFrom(t, []string{"a.example.com", "b.example.com"}, requests, opts)
			if !slices.Equal(got, tc.want) {
				t.Errorf("forwarded requests for %q, want %q", got, tc.want)
			}
		})
	}
}
