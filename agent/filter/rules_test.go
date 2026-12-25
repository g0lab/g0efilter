//nolint:testpackage // exercises unexported rule snapshots and openings
package filter

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/agent/policy"
	"golang.org/x/net/dns/dnsmessage"
)

func patternRules(patterns []string) *Rules {
	allow := make([]policy.DomainRule, 0, len(patterns))
	for _, p := range patterns {
		allow = append(allow, policy.DomainRule{Pattern: p})
	}

	return NewRules(allow, nil)
}

func grant(entry string, expires time.Time) policy.Grant {
	rule, err := policy.ParseDomainRule(entry)
	if err != nil {
		panic(err)
	}

	return policy.Grant{Entry: entry, Rule: rule, Expires: expires}
}

func queryA(t *testing.T, handler *dnsHandler, name string) string {
	t.Helper()

	w := &mockDNSResponseWriter{}
	handler.handle(w, newQuery(t, name+".", typeA))

	if len(w.responses) != 1 {
		t.Fatalf("query %s: got %d replies, want one", name, len(w.responses))
	}

	answers := w.firstReply(t).Answers
	if len(answers) == 0 {
		t.Fatalf("query %s: no answer", name)
	}

	a, ok := answers[0].Body.(*dnsmessage.AResource)
	if !ok {
		t.Fatalf("query %s: answer %v is not an A record", name, answers[0])
	}

	return netip.AddrFrom4(a.A).String()
}

func TestADomainSetWhileServingResolvesOnTheNextQueryAndLapsesWhenRemoved(t *testing.T) {
	t.Parallel()

	upstream := startTestUpstream(t, map[string][]dnsmessage.Resource{
		"api.example.com./A": {resourceA(t, "api.example.com.", "192.0.2.10", 300)},
	})

	rules := patternRules([]string{"github.com"})
	handler := createDNSHandler(rules, Options{DNSUpstreams: []string{upstream}})

	if got := queryA(t, handler, "api.example.com"); got != "0.0.0.0" {
		t.Fatalf("before the grant: answer %s, want the sinkhole", got)
	}

	rules.Set([]policy.DomainRule{{Pattern: "github.com"}}, []policy.Grant{
		grant("api.example.com", time.Now().Add(time.Hour)),
	})

	if got := queryA(t, handler, "api.example.com"); got != "192.0.2.10" {
		t.Fatalf("after the grant: answer %s, want the upstream address", got)
	}

	rules.Set([]policy.DomainRule{{Pattern: "github.com"}}, nil)

	if got := queryA(t, handler, "api.example.com"); got != "0.0.0.0" {
		t.Fatalf("after the grant was withdrawn: answer %s, want the sinkhole", got)
	}
}

func TestAGrantStopsAdmittingAtItsExpiryBeforeItIsWithdrawn(t *testing.T) {
	t.Parallel()

	now := time.Now()
	rules := NewRules([]policy.DomainRule{{Pattern: "github.com"}}, []policy.Grant{
		grant("lapsed.example.com", now.Add(-time.Second)),
		grant("live.example.com", now.Add(time.Hour)),
	})

	allow := rules.load().allow

	if allow.allows("lapsed.example.com") {
		t.Error("a lapsed grant still admits; nothing may depend on the supervisor's timer")
	}

	if !allow.allows("live.example.com") || !allow.allows("github.com") {
		t.Error("dropping a lapsed grant withdrew a live grant or a permanent rule")
	}

	if got := rules.load().openings("lapsed.example.com"); len(got) != 0 {
		t.Errorf("openings for a lapsed grant = %v, want none", got)
	}
}

func TestAConnectionKeepsTheRulesItWasAdmittedUnder(t *testing.T) {
	t.Parallel()

	rules := patternRules(nil)

	var (
		mu      sync.Mutex
		allowed []bool
		wg      sync.WaitGroup
	)

	handler := func(conn net.Conn, allow *hostMatcher, _ Options) error {
		defer wg.Done()

		ok := allow.allows("api.example.com")

		mu.Lock()

		allowed = append(allowed, ok)

		mu.Unlock()

		return conn.Close()
	}

	dispatch := func() {
		client, server := net.Pipe()

		t.Cleanup(func() { _ = client.Close() })

		wg.Add(1)
		dispatchConn(t.Context(), nil, server, handler, rules, Options{}, "https")
		wg.Wait()
	}

	dispatch()
	rules.Set([]policy.DomainRule{{Pattern: "api.example.com"}}, nil)
	dispatch()

	if len(allowed) != 2 || allowed[0] || !allowed[1] {
		t.Errorf("allowed per connection = %v, want [false true]", allowed)
	}
}

func TestAnAnswerOpensOnlyWhatTheRulesCoveringItAllow(t *testing.T) {
	t.Parallel()

	soon := time.Now().Add(time.Hour).Truncate(time.Second)
	later := soon.Add(time.Hour)
	tcp443 := policy.DomainRule{Pattern: "api.example.com", Proto: policy.ProtoTCP, Port: 443}
	udp443 := policy.DomainRule{Pattern: "api.example.com", Proto: policy.ProtoUDP, Port: 443}

	cases := map[string]struct {
		permanent []policy.DomainRule
		grants    []policy.Grant
		want      []opening
	}{
		"a permanent unconstrained entry opens every port with no cap": {
			permanent: []policy.DomainRule{{Pattern: "*.example.com"}},
			grants:    []policy.Grant{grant("api.example.com", soon)},
			want:      []opening{{}},
		},
		"a grant alone closes when it lapses": {
			grants: []policy.Grant{grant("tcp/api.example.com:443", soon)},
			want:   []opening{{rules: []policy.DomainRule{tcp443}, until: soon}},
		},
		"grants open soonest first and a permanent constraint comes last, uncapped": {
			permanent: []policy.DomainRule{udp443},
			grants:    []policy.Grant{grant("api.example.com", later), grant("tcp/api.example.com:443", soon)},
			want: []opening{
				{rules: []policy.DomainRule{tcp443}, until: soon},
				{rules: nil, until: later},
				{rules: []policy.DomainRule{udp443}},
			},
		},
		"a name no rule covers opens nothing": {
			permanent: []policy.DomainRule{{Pattern: "github.com"}},
			grants:    []policy.Grant{grant("other.example.com", soon)},
			want:      nil,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := NewRules(tc.permanent, tc.grants).load().openings("api.example.com")
			if len(got) != len(tc.want) {
				t.Fatalf("openings = %+v, want %+v", got, tc.want)
			}

			for i := range got {
				if !got[i].until.Equal(tc.want[i].until) || len(got[i].rules) != len(tc.want[i].rules) {
					t.Fatalf("openings[%d] = %+v, want %+v", i, got[i], tc.want[i])
				}

				for j := range got[i].rules {
					if got[i].rules[j] != tc.want[i].rules[j] {
						t.Errorf("openings[%d].rules[%d] = %+v, want %+v", i, j, got[i].rules[j], tc.want[i].rules[j])
					}
				}
			}
		})
	}
}

func TestAGrantedAnswerReportsItsExpiryToTheResolvedHook(t *testing.T) {
	t.Parallel()

	upstream := startTestUpstream(t, map[string][]dnsmessage.Resource{
		"api.example.com./A": {resourceA(t, "api.example.com.", "192.0.2.10", 300)},
	})

	expires := time.Now().Add(time.Hour).Truncate(time.Second)

	var gotUntil []time.Time

	handler := createDNSHandler(NewRules(nil, []policy.Grant{grant("api.example.com", expires)}), Options{
		DNSUpstreams: []string{upstream},
		OnResolved: func(_ []string, _ uint32, _ []policy.DomainRule, until time.Time) {
			gotUntil = append(gotUntil, until)
		},
	})

	queryA(t, handler, "api.example.com")

	if len(gotUntil) != 1 || !gotUntil[0].Equal(expires) {
		t.Errorf("resolved hook until = %v, want [%v]", gotUntil, expires)
	}
}

// A relay that stops rewriting its grants file must not leave the grants working
// until their own, later, expiry.
func TestAGrantStopsAdmittingAtItsFilesValidUntilBeforeItsOwnExpiry(t *testing.T) {
	t.Parallel()

	now := time.Now()
	stale := grant("stale.example.com", now.Add(time.Hour))
	stale.Until = now.Add(-time.Second)

	rules := NewRules(nil, []policy.Grant{stale, grant("live.example.com", now.Add(time.Hour))})
	allow := rules.load().allow

	if allow.allows("stale.example.com") {
		t.Error("a grant past its file's validUntil still admits")
	}

	if !allow.allows("live.example.com") {
		t.Error("dropping a grant past its validUntil withdrew another grant")
	}
}

func TestAGrantedAnswerReportsTheFilesValidUntilWhenItIsSooner(t *testing.T) {
	t.Parallel()

	upstream := startTestUpstream(t, map[string][]dnsmessage.Resource{
		"api.example.com./A": {resourceA(t, "api.example.com.", "192.0.2.10", 300)},
	})

	until := time.Now().Add(5 * time.Minute).Truncate(time.Second)
	refreshed := grant("api.example.com", until.Add(time.Hour))
	refreshed.Until = until

	var gotUntil []time.Time

	handler := createDNSHandler(NewRules(nil, []policy.Grant{refreshed}), Options{
		DNSUpstreams: []string{upstream},
		OnResolved: func(_ []string, _ uint32, _ []policy.DomainRule, until time.Time) {
			gotUntil = append(gotUntil, until)
		},
	})

	queryA(t, handler, "api.example.com")

	if len(gotUntil) != 1 || !gotUntil[0].Equal(until) {
		t.Errorf("resolved hook until = %v, want [%v]: the dns-strict entries must not outlive validUntil",
			gotUntil, until)
	}
}

// Patterns are normalized once, when the rules are set, so however a rule or grant is
// written it must still find the constraints of the lowercase ASCII name queried.
func TestOpeningsFindARuleHoweverItsNameIsWritten(t *testing.T) {
	t.Parallel()

	expires := time.Now().Add(time.Hour)
	granted := grant("Granted.Example.com", expires)
	granted.Rule = policy.DomainRule{Pattern: "Granted.Example.com.", Proto: "tcp", Port: 443}

	written := []policy.DomainRule{
		{Pattern: "API.Example.com.", Proto: "tcp", Port: 443},
		{Pattern: "*.B\u00fccher.example", Proto: "udp", Port: 53},
	}
	rules := NewRules(written, []policy.Grant{granted})

	for host, port := range map[string]int{
		"api.example.com": 443, "www.xn--bcher-kva.example": 53, "granted.example.com": 443,
	} {
		got := rules.load().openings(host)
		if len(got) != 1 || len(got[0].rules) != 1 || got[0].rules[0].Port != port {
			t.Errorf("openings(%q) = %+v, want port %d alone", host, got, port)
		}
	}

	if written[0].Pattern != "API.Example.com." {
		t.Error("setting the rules rewrote the caller's policy")
	}
}
