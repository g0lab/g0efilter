//nolint:testpackage // exercises the unexported supervisor and reload path
package g0efilter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/agent/actions"
	"github.com/g0lab/g0efilter/agent/filter"
	"github.com/g0lab/g0efilter/agent/internal/doccheck"
	"github.com/g0lab/g0efilter/agent/logging"
	"github.com/g0lab/g0efilter/agent/metrics"
	"github.com/g0lab/g0efilter/agent/policy"
	"golang.org/x/net/dns/dnsmessage"
)

func mustGrant(t *testing.T, entry string, expires time.Time) policy.Grant {
	t.Helper()

	rule, err := policy.ParseDomainRule(entry)
	if err != nil {
		t.Fatalf("parse %q: %v", entry, err)
	}

	return policy.Grant{Entry: entry, Rule: rule, Expires: expires}
}

func records(t *testing.T, buf *syncBuffer) []map[string]any {
	t.Helper()

	var out []map[string]any

	for line := range strings.SplitSeq(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}

		var rec map[string]any

		err := json.Unmarshal([]byte(line), &rec)
		if err != nil {
			t.Fatalf("decode %q: %v", line, err)
		}

		out = append(out, rec)
	}

	return out
}

func grantEvents(t *testing.T, buf *syncBuffer) []string {
	t.Helper()

	var events []string

	for _, rec := range records(t, buf) {
		if rec["action"] == actions.ActionPolicy {
			events = append(events, fmt.Sprint(rec["msg"], " ", rec["entry"]))
		}
	}

	return events
}

func TestOnlyGrantsThatHaveNotLapsedAreInForce(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	lapsed := mustGrant(t, "old.example.com", now)
	later := mustGrant(t, "later.example.com", now.Add(2*time.Hour))
	sooner := mustGrant(t, "sooner.example.com", now.Add(time.Hour))

	active, next := activeGrants([]policy.Grant{lapsed, later, sooner}, now)

	if len(active) != 2 || active[0].Entry != "later.example.com" || active[1].Entry != "sooner.example.com" {
		t.Errorf("active = %+v, want later and sooner; a grant lapses at its expiry instant", active)
	}

	if !next.Equal(sooner.Expires) {
		t.Errorf("next = %v, want the soonest expiry %v", next, sooner.Expires)
	}

	if _, none := activeGrants([]policy.Grant{lapsed}, now); !none.IsZero() {
		t.Errorf("next = %v with nothing in force, want zero", none)
	}
}

func TestGrantChangesAreRecordedAsPolicyDecisions(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	kept := mustGrant(t, "kept.example.com", now.Add(time.Hour))
	// The same instant in another zone is the same grant, not a change.
	keptElsewhere := kept
	keptElsewhere.Expires = kept.Expires.In(time.FixedZone("AEDT", 11*60*60))
	lapsed := mustGrant(t, "lapsed.example.com", now)
	withdrawn := mustGrant(t, "withdrawn.example.com", now.Add(time.Hour))
	added := mustGrant(t, "tcp/added.example.com:443", now.Add(time.Hour))

	lg, buf := supervisorLogger()
	logGrantChanges(lg, actions.ModeDNSStrict,
		[]policy.Grant{kept, lapsed, withdrawn}, []policy.Grant{keptElsewhere, added}, now)

	want := []string{
		"policy.grant_added tcp/added.example.com:443",
		"policy.grant_expired lapsed.example.com",
		"policy.grant_removed withdrawn.example.com",
	}

	got := grantEvents(t, buf)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	rec := records(t, buf)[0]
	if rec["host"] != "added.example.com" || rec["expires"] != "2026-12-01T07:00:00Z" ||
		rec["mode"] != actions.ModeDNSStrict || rec["alert"] != nil {
		t.Errorf("record = %v, want host, UTC expires, mode and no alert", rec)
	}
}

func TestAGrantRecordCarriesTheDocumentedFields(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer

	lg := logging.New("INFO", io.Discard, logging.WithDecisionWriter(&buf))
	added := mustGrant(t, "api.example.com", time.Now().Add(time.Hour))
	logGrantChanges(lg, actions.ModeDNS, nil, []policy.Grant{added}, time.Now())

	var rec map[string]any

	err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec)
	if err != nil {
		t.Fatalf("a grant change was not a decision record: %q: %v", buf.String(), err)
	}

	fields, err := doccheck.DecisionFields("policy")
	if err != nil {
		t.Fatal(err)
	}

	for _, field := range fields {
		if _, ok := rec[field]; !ok {
			t.Errorf("policy record lacks documented field %q: %v", field, rec)
		}
	}
}

func TestOnlyDomainAndGrantChangesApplyInPlace(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	github := policy.DomainRule{Pattern: "github.com"}
	extra := policy.DomainRule{Pattern: "extra.example.com"}
	grant := mustGrant(t, "api.example.com", now.Add(time.Hour))
	shorter := mustGrant(t, "api.example.com", now.Add(time.Minute))
	longer := mustGrant(t, "api.example.com", now.Add(2*time.Hour))

	base := func(rules []policy.DomainRule, grants ...policy.Grant) *policy.Policy {
		return &policy.Policy{AllowDomainRules: rules, Grants: grants, AllowIPs: []string{"192.0.2.1"}}
	}
	both := []policy.DomainRule{github, extra}
	tcpGitHub := []policy.DomainRule{{Pattern: "github.com", Proto: "tcp", Port: 443}}
	withIP := base([]policy.DomainRule{github}, grant)
	withIP.AllowIPs = append(withIP.AllowIPs, "192.0.2.2")
	allowByDefault := base([]policy.DomainRule{github}, grant)
	allowByDefault.DefaultAction = policy.DefaultActionAllow
	withDeny := base([]policy.DomainRule{github}, grant)
	withDeny.DenyDomains = []string{"bad.example.com"}

	cases := map[string]struct {
		mode string
		next *policy.Policy
		want bool
	}{
		"https: a domain added":                 {actions.ModeHTTPS, base(both, grant), true},
		"https: a domain removed":               {actions.ModeHTTPS, base(nil, grant), true},
		"https: a grant withdrawn":              {actions.ModeHTTPS, base([]policy.DomainRule{github}), true},
		"dns-strict: a domain added":            {actions.ModeDNSStrict, base(both, grant), true},
		"dns-strict: a grant extended":          {actions.ModeDNSStrict, base([]policy.DomainRule{github}, longer), true},
		"dns-strict: a grant made permanent":    {actions.ModeDNSStrict, base([]policy.DomainRule{github, grant.Rule}), true},
		"dns-strict: a domain removed":          {actions.ModeDNSStrict, base(nil, grant), false},
		"dns-strict: a grant withdrawn":         {actions.ModeDNSStrict, base([]policy.DomainRule{github}), false},
		"dns-strict: a grant shortened":         {actions.ModeDNSStrict, base([]policy.DomainRule{github}, shorter), false},
		"dns-strict: a domain narrowed to port": {actions.ModeDNSStrict, base(tcpGitHub, grant), false},
		"an IP added":                           {actions.ModeHTTPS, withIP, false},
		"the default action changed":            {actions.ModeHTTPS, allowByDefault, false},
		"a denylist entry added":                {actions.ModeHTTPS, withDeny, false},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := config{mode: tc.mode, defaultAction: policy.DefaultActionDeny}
			running := &services{pol: base([]policy.DomainRule{github}, grant), grants: []policy.Grant{grant}}

			if got := appliesInPlace(cfg, cfg, running, tc.next, now); got != tc.want {
				t.Errorf("appliesInPlace = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAModeChangeNeedsARebuild(t *testing.T) {
	t.Parallel()

	pol := &policy.Policy{AllowDomainRules: []policy.DomainRule{{Pattern: "github.com"}}}
	cfg := config{mode: actions.ModeHTTPS, defaultAction: policy.DefaultActionDeny}
	dnsMode := cfg
	dnsMode.mode = actions.ModeDNS

	if appliesInPlace(cfg, dnsMode, &services{pol: pol}, pol, time.Now()) {
		t.Error("a mode change applied in place; it needs new listeners and a new ruleset")
	}
}

func TestALapsedGrantIsWithdrawnFromTheRunningRules(t *testing.T) {
	t.Parallel()

	now := time.Now()
	grant := mustGrant(t, "api.example.com", now.Add(time.Minute))
	pol := &policy.Policy{Grants: []policy.Grant{grant}}
	svc := &services{pol: pol, rules: filter.NewRules(nil, pol.Grants), grants: pol.Grants}

	if grantCheck(svc.grants, now) == nil {
		t.Fatal("no expiry check is scheduled while a grant is in force")
	}

	lg, buf := supervisorLogger()

	expireGrants(lg, actions.ModeDNS, svc, now)

	if len(svc.grants) != 1 || len(grantEvents(t, buf)) != 0 {
		t.Fatalf("a grant still in force changed: grants %v, events %v", svc.grants, grantEvents(t, buf))
	}

	expireGrants(lg, actions.ModeDNS, svc, grant.Expires)

	if len(svc.grants) != 0 {
		t.Errorf("grants in force after expiry = %v, want none", svc.grants)
	}

	if got := grantEvents(t, buf); len(got) != 1 || got[0] != "policy.grant_expired api.example.com" {
		t.Errorf("events = %v, want one policy.grant_expired", got)
	}

	if grantCheck(svc.grants, grant.Expires) != nil {
		t.Error("an expiry check is still scheduled with no grant in force")
	}
}

func TestAGrantThatLapsedDuringARejectedReloadIsWithdrawnAtOnce(t *testing.T) {
	t.Parallel()

	expires := time.Now().Add(time.Minute)
	grant := mustGrant(t, "api.example.com", expires)
	pol := &policy.Policy{Grants: []policy.Grant{grant}}
	svc := &services{pol: pol, rules: filter.NewRules(nil, pol.Grants), grants: pol.Grants}

	// A rejected reload leaves svc untouched; the supervisor next looks after the expiry.
	check := grantCheck(svc.grants, expires.Add(time.Second))
	if check == nil {
		t.Fatal("no expiry check is scheduled for a grant still in force past its expiry")
	}

	select {
	case <-check:
	case <-time.After(policyPollInterval):
		t.Fatal("the expiry check for an already lapsed grant did not fire at once")
	}

	lg, buf := supervisorLogger()
	expireGrants(lg, actions.ModeDNS, svc, expires.Add(time.Second))

	if len(svc.grants) != 0 {
		t.Errorf("grants in force = %v, want none", svc.grants)
	}

	if got := grantEvents(t, buf); len(got) != 1 || got[0] != "policy.grant_expired api.example.com" {
		t.Errorf("events = %v, want one policy.grant_expired", got)
	}
}

func TestABlockedTTLOutsideItsRangeFallsBackToTheDefault(t *testing.T) {
	t.Parallel()

	read := func(env string) uint32 {
		return normalizeBlockedTTL(config{dnsBlockedTTL: parseUint32Default(env, 0)}, discardLogger()).dnsBlockedTTL
	}

	for _, env := range []string{"0", "-5", "86401", "4294967296", "soon"} {
		if got := read(env); got != filter.DefaultBlockedTTL {
			t.Errorf("DNS_BLOCKED_TTL %q normalized to %d, want %d", env, got, filter.DefaultBlockedTTL)
		}
	}

	if got := read(" 2 "); got != 2 {
		t.Errorf("DNS_BLOCKED_TTL 2 normalized to %d, want 2", got)
	}
}

func startUpstream(t *testing.T, name, ip string) string {
	t.Helper()

	var lc net.ListenConfig

	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}

	t.Cleanup(func() { _ = pc.Close() })

	answer := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: 300},
		Body:   &dnsmessage.AResource{A: netip.MustParseAddr(ip).As4()},
	}

	go func() {
		buf := make([]byte, 65535)

		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}

			var query dnsmessage.Message
			if query.Unpack(buf[:n]) != nil {
				continue
			}

			reply := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: query.ID, Response: true, RecursionDesired: query.RecursionDesired},
				Questions: query.Questions,
			}

			if len(query.Questions) > 0 && query.Questions[0].Name.String() == name &&
				query.Questions[0].Type == dnsmessage.TypeA {
				reply.Answers = []dnsmessage.Resource{answer}
			}

			out, err := reply.Pack()
			if err == nil {
				_, _ = pc.WriteTo(out, from)
			}
		}
	}()

	return pc.LocalAddr().String()
}

// lookup waits for the DNS listener to answer, then returns the first A record.
func lookup(t *testing.T, addr, name string) string {
	t.Helper()

	question := dnsmessage.Question{
		Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}

	query, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{question},
	}).Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}

	deadline := time.Now().Add(10 * time.Second)

	for {
		if ip, ok := exchangeA(t, addr, query); ok {
			return ip
		}

		if time.Now().After(deadline) {
			t.Fatalf("no answer for %s from %s", name, addr)
		}

		time.Sleep(20 * time.Millisecond)
	}
}

func exchangeA(t *testing.T, addr string, query []byte) (string, bool) {
	t.Helper()

	var d net.Dialer

	conn, err := d.DialContext(t.Context(), "udp", addr)
	if err != nil {
		return "", false
	}

	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(time.Second))

	_, err = conn.Write(query)
	if err != nil {
		return "", false
	}

	buf := make([]byte, 65535)

	n, err := conn.Read(buf)
	if err != nil {
		return "", false
	}

	var reply dnsmessage.Message
	if reply.Unpack(buf[:n]) != nil || len(reply.Answers) == 0 {
		return "", false
	}

	a, ok := reply.Answers[0].Body.(*dnsmessage.AResource)
	if !ok {
		return "", false
	}

	return netip.AddrFrom4(a.A).String(), true
}

func TestAGrantAddedToThePolicyFileResolvesWithoutRestartingTheProxy(t *testing.T) {
	t.Parallel()

	lg, buf := supervisorLogger()
	cfg := reloadTestConfig(t)
	cfg.mode = actions.ModeDNS
	cfg.dnsPort = freeTCPPort(t)
	cfg.dnsBlockedTTL = 2
	cfg.dnsUpstreams = []string{startUpstream(t, "api.example.com.", "192.0.2.10")}
	cfg.bootstrap = datapathOf(cfg)
	cfg.health = &runtimeHealth{}
	cfg.metrics = metrics.New()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	pol := &policy.Policy{AllowDomainRules: []policy.DomainRule{{Pattern: "github.com"}}}
	svc := startServiceGroup(ctx, cfg, pol, lg)

	defer func() { svc.stop(lg) }()

	addr := net.JoinHostPort("127.0.0.1", cfg.dnsPort)

	if got := lookup(t, addr, "api.example.com."); got != "0.0.0.0" {
		t.Fatalf("before the grant: %s, want the sinkhole", got)
	}

	next := &policy.Policy{
		AllowDomainRules: pol.AllowDomainRules,
		Grants:           []policy.Grant{mustGrant(t, "api.example.com", time.Now().Add(time.Hour))},
	}
	cfg = applyReload(ctx, cfg, policyUpdate{hash: "next", pol: next}, lg, &svc)

	if got := lookup(t, addr, "api.example.com."); got != "192.0.2.10" {
		t.Fatalf("after the grant: %s, want the upstream address", got)
	}

	if listens := strings.Count(buf.String(), `"msg":"dns.listen"`); listens != 1 {
		t.Errorf("the DNS proxy started %d times, want once: an added grant must not restart it", listens)
	}

	if !strings.Contains(buf.String(), `"in_place":true`) || cfg.health.applied != "next" {
		t.Errorf("the reload was not reported as applied in place:\n%s", buf.String())
	}
}

// A relay that stops rewriting its grants file, crashed or cut off, must not
// leave its grants working until their own expiry.
func TestAGrantPastItsFilesValidUntilIsWithdrawnSayingWhy(t *testing.T) {
	t.Parallel()

	now := time.Now()
	grant := mustGrant(t, "tcp/api.example.com:443", now.Add(time.Hour))
	grant.Until = now.Add(time.Minute)
	pol := &policy.Policy{Grants: []policy.Grant{grant}}
	svc := &services{pol: pol, rules: filter.NewRules(nil, pol.Grants), grants: pol.Grants}

	if _, next := activeGrants(pol.Grants, now); !next.Equal(grant.Until) {
		t.Fatalf("next lapse = %v, want the file's validUntil %v", next, grant.Until)
	}

	lg, buf := supervisorLogger()
	expireGrants(lg, actions.ModeDNSStrict, svc, grant.Until)

	if len(svc.grants) != 0 {
		t.Fatalf("grants in force past validUntil = %v, want none", svc.grants)
	}

	recs := records(t, buf)
	if len(recs) != 1 || recs[0]["msg"] != "policy.grant_expired" || recs[0]["reason"] == nil ||
		recs[0]["expires"] != grant.Expires.UTC().Format(time.RFC3339) {
		t.Errorf("records = %v, want one policy.grant_expired giving the reason and the grant's own expiry", recs)
	}
}

// A relay refreshes validUntil every few minutes; that must not rebuild the
// dns-strict sets nor read as the grant being removed and added again.
func TestARefreshedValidUntilAppliesInPlaceWithoutLoggingAChange(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	running := mustGrant(t, "tcp/api.example.com:443", now.Add(time.Hour))
	running.Until = now.Add(3 * time.Minute)
	refreshed, cut := running, running
	refreshed.Until = now.Add(5 * time.Minute)
	cut.Until = now.Add(time.Minute)

	cfg := config{mode: actions.ModeDNSStrict, defaultAction: policy.DefaultActionDeny}
	svc := &services{pol: &policy.Policy{Grants: []policy.Grant{running}}, grants: []policy.Grant{running}}

	if !appliesInPlace(cfg, cfg, svc, &policy.Policy{Grants: []policy.Grant{refreshed}}, now) {
		t.Error("a later validUntil needed a rebuild")
	}

	if appliesInPlace(cfg, cfg, svc, &policy.Policy{Grants: []policy.Grant{cut}}, now) {
		t.Error("an earlier validUntil applied in place; the addresses it opened must be cleared")
	}

	lg, buf := supervisorLogger()
	logGrantChanges(lg, actions.ModeDNSStrict, []policy.Grant{running}, []policy.Grant{refreshed}, now)

	if got := grantEvents(t, buf); len(got) != 0 {
		t.Errorf("events = %v, want none for a refreshed validUntil", got)
	}
}
