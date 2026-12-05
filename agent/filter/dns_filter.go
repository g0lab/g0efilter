package filter

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/g0lab/g0efilter/agent/actions"
	"github.com/g0lab/g0efilter/agent/policy"
	"github.com/g0lab/g0efilter/agent/recovery"
)

const (
	dnsStartWait       = 2 * time.Second
	dnsShutdownTimeout = 5 * time.Second
)

var errDNSServerExited = errors.New("dns server exited unexpectedly")

// Serve53 starts a DNS proxy server that filters requests based on an allowlist of domains.
func Serve53(ctx context.Context, rules *Rules, opts Options) error {
	if opts.ListenAddr == "" {
		opts.ListenAddr = ":65053"
	}

	handler := createDNSHandler(rules, opts)
	udpSrv, tcpSrv := setupDNSServers(opts.ListenAddr, handler)

	if opts.Logger != nil && handler.routesNamespaceQueries() {
		opts.Logger.Info("dns.docker_namespace_upstreams", "upstreams", handler.namespaceUpstreams,
			"note", "queries from outside loopback skip 127.0.0.11, which forwards from this namespace")
	}

	return runDNSServers(ctx, udpSrv, tcpSrv, handler.upstreams, opts)
}

func createDNSHandler(rules *Rules, opts Options) *dnsHandler {
	clusterUpstreams, suffixes := clusterResolvers()
	upstreams := selectedUpstreams(opts)

	opts.Denylist = NormalizePatterns(opts.Denylist)
	opts.denyMatcher = newMatcher(opts.Denylist)

	var limiter *dnsRateLimiter
	if opts.DNSHardening {
		limiter = newDNSRateLimiter(opts.DNSRateQPS, opts.DNSRateBurst)
	}

	return &dnsHandler{
		clusterUpstreams:   clusterUpstreams,
		clusterSuffixes:    suffixes,
		namespaceUpstreams: namespaceUpstreams(resolvConfPath, os.Getenv("KUBERNETES_SERVICE_HOST") != ""),
		search:             clusterSearch(),
		rules:              rules,
		ipAllow:            newIPAllowlist(opts.AllowIPs),
		opts:               opts,
		upstreams:          upstreams,
		timeout:            timeoutFromOptions(opts, 3*time.Second),
		limiter:            limiter,
	}
}

func setupDNSServers(listenAddr string, handler *dnsHandler) (*dnsServer, *dnsServer) {
	return newDNSServer("udp", listenAddr, handler), newDNSServer("tcp", listenAddr, handler)
}

func runDNSServers(
	ctx context.Context,
	udpSrv, tcpSrv *dnsServer,
	upstreams []string,
	opts Options,
) error {
	if opts.Logger != nil {
		opts.Logger.Info("dns.listen",
			"udp", opts.ListenAddr,
			"tcp", opts.ListenAddr,
			"upstreams", upstreams,
		)
	}

	servers := []*dnsServer{udpSrv, tcpSrv}

	errCh := make(chan error, len(servers))
	for _, srv := range servers {
		srv.serve(errCh, opts)
	}

	if opts.OnListening != nil {
		go reportListening(ctx, servers, opts.OnListening)
	}

	select {
	case <-ctx.Done():
		stopDNSServers(ctx, servers)

		return nil
	case serveErr := <-errCh:
		stopDNSServers(ctx, servers)

		return serveErr
	}
}

// reportListening calls listening once every server holds its socket, and not
// at all if one exits or ctx ends first.
func reportListening(ctx context.Context, servers []*dnsServer, listening func()) {
	for _, srv := range servers {
		select {
		case <-srv.started:
		case <-srv.done:
			return
		case <-ctx.Done():
			return
		}
	}

	listening()
}

func stopDNSServers(ctx context.Context, servers []*dnsServer) {
	var wg sync.WaitGroup

	for _, srv := range servers {
		wg.Go(func() { srv.stop(ctx) })
	}

	wg.Wait()
}

type dnsHandler struct {
	clusterUpstreams   []string
	clusterSuffixes    []string
	namespaceUpstreams []string
	search             []string // the pod's search list, outside Kubernetes empty
	rules              *Rules
	ipAllow            *ipAllowlist
	opts               Options
	upstreams          []string
	timeout            time.Duration
	limiter            *dnsRateLimiter
}

// ipAllowlist matches resolved IPs against the policy IP/CIDR allowlist.
type ipAllowlist struct {
	exact map[string]struct{}
	cidrs []*net.IPNet
}

func newIPAllowlist(entries []string) *ipAllowlist {
	m := &ipAllowlist{exact: make(map[string]struct{}, len(entries)), cidrs: nil}

	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}

		rule, err := policy.ParseIPPortRule(e)
		if err != nil {
			continue
		}

		_, ipnet, err := net.ParseCIDR(rule.Addr)
		if err == nil {
			m.cidrs = append(m.cidrs, ipnet)

			continue
		}

		if ip := net.ParseIP(rule.Addr); ip != nil {
			m.exact[ip.String()] = struct{}{}
		}
	}

	return m
}

func (m *ipAllowlist) len() int {
	return len(m.exact) + len(m.cidrs)
}

func (m *ipAllowlist) contains(ip net.IP) bool {
	if m == nil || ip == nil {
		return false
	}

	if _, ok := m.exact[ip.String()]; ok {
		return true
	}

	for _, n := range m.cidrs {
		if n.Contains(ip) {
			return true
		}
	}

	return false
}

// sanitizeAndLogQname validates and sanitizes the DNS query name. ok is false
// when a name was present but invalid; such queries must be refused, not policy-checked.
func (handler *dnsHandler) sanitizeAndLogQname(
	lg *slog.Logger,
	rawQname string,
	qtype uint16,
	remoteAddr string,
	remotePort int,
) (string, bool) {
	qname := strings.TrimSuffix(rawQname, ".")

	// Validate and sanitize DNS query name before using in logs
	sanitizedQname, valid := sanitizeDNSQname(qname)
	if !valid && qname != "" {
		if lg != nil {
			lg.Info("dns.qname_invalid",
				"raw_qname", qname,
				"qtype", typeString(qtype),
				"source_ip", remoteAddr,
				"source_port", remotePort,
			)
		}

		return "", false
	}

	if valid {
		qname = sanitizedQname
	}

	// Debug: Log DNS query details
	if lg != nil {
		lg.Debug("dns.query",
			"qname", qname,
			"qtype", typeString(qtype),
			"source_ip", remoteAddr,
			"source_port", remotePort,
		)
	}

	return qname, true
}

// handle processes incoming DNS requests and enforces the allowlist policy.
func (handler *dnsHandler) handle(writer dnsWriter, request *dnsQuery) {
	defer recovery.Guard(handler.opts.Logger, "dns")

	lg := handler.opts.Logger

	remoteAddr, remotePort := handler.parseRemoteAddr(writer)

	if handler.rateLimited(lg, writer, request, remoteAddr, remotePort) {
		return
	}

	flowID := handler.emitSyntheticEvent(lg, writer, remoteAddr, remotePort)

	if request.question == nil {
		handler.respondWithError(writer, request, rcodeRefused)

		return
	}

	question := request.question
	qname, qnameOK := handler.sanitizeAndLogQname(lg, question.name, question.qtype, remoteAddr, remotePort)
	qtype := question.qtype

	// Refused in every policy mode: an invalid name passed through as "" would
	// bypass the denylist and hardening checks under default-allow.
	if !qnameOK {
		handler.respondWithError(writer, request, rcodeRefused)

		return
	}

	if handler.blockExfilQuery(lg, writer, request, qname, qtype, remoteAddr, remotePort, flowID) {
		return
	}

	enforce := (qtype == typeA || qtype == typeAAAA)
	rules := handler.rules.load()
	permitted := hostPermittedBy(qname, rules.allow, handler.opts)

	if lg != nil {
		lg.Debug("dns.allowlist_check", "qname", qname, "qtype", typeString(qtype), "allowed", permitted, "enforce", enforce)
	}

	wasAudited := audited(permitted, handler.opts)

	if wasAudited {
		handler.logAuditedQuery(lg, qname, qtype, remoteAddr, remotePort, flowID)
	} else if !permitted {
		handler.handleNotPermitted(lg, writer, request, qname, qtype, remoteAddr, remotePort, flowID, rules.allow)

		return
	}

	maybeLearnHostBy(qname, rules.allow, handler.opts)

	if wasAudited {
		rules = nil
	}

	handler.handleAllowedRequest(lg, writer, request, qname, qtype, remoteAddr, remotePort, flowID, rules)
}

// parseRemoteAddr extracts the IP address and port from the remote client.
func (handler *dnsHandler) parseRemoteAddr(writer dnsWriter) (string, int) {
	remoteAddr := ""
	remotePort := 0

	if writer != nil && writer.RemoteAddr() != nil {
		remote := writer.RemoteAddr().String()

		host, port, err := net.SplitHostPort(remote)
		if err == nil {
			remoteAddr = host

			p, parseErr := strconv.Atoi(port)
			if parseErr == nil {
				remotePort = p
			}
		} else {
			remoteAddr = remote
		}
	}

	return remoteAddr, remotePort
}

// emitSyntheticEvent emits a synthetic nflog event for this DNS request and returns the flow ID.
func (handler *dnsHandler) emitSyntheticEvent(
	lg *slog.Logger,
	writer dnsWriter,
	remoteAddr string,
	remotePort int,
) string {
	if lg == nil {
		return ""
	}

	dst := ""
	if writer != nil && writer.LocalAddr() != nil {
		dst = writer.LocalAddr().String()
	}

	if dst == "" && len(handler.upstreams) > 0 {
		dst = handler.upstreams[0]
	}

	if dst != "" {
		return EmitSyntheticUDP(lg, "dns", remoteAddr, remotePort, dst)
	}

	return ""
}

// respondWithError sends a DNS error response with the specified error code.
func (handler *dnsHandler) respondWithError(writer dnsWriter, request *dnsQuery, rcode int) {
	_ = writer.Reply(request.reply(rcode))
}

// rateLimited enforces the per-source query cap before any other work. It protects
// the proxy itself, so it applies even under audit/learning mode. Returns true when
// the request was refused.
func (handler *dnsHandler) rateLimited(
	lg *slog.Logger,
	writer dnsWriter,
	request *dnsQuery,
	remoteAddr string,
	remotePort int,
) bool {
	if handler.limiter == nil || handler.limiter.allow(remoteAddr) {
		return false
	}

	if lg != nil {
		lg.Warn("dns.rate_limited", "component", "dns", "source_ip", remoteAddr, "source_port", remotePort)
	}

	handler.respondWithError(writer, request, rcodeRefused)

	return true
}

// blockExfilQuery applies the anti-exfil query checks. Returns true when the
// request was answered (REFUSED). Under audit/learning mode violations are
// logged but the query proceeds.
func (handler *dnsHandler) blockExfilQuery(
	lg *slog.Logger,
	writer dnsWriter,
	request *dnsQuery,
	qname string,
	qtype uint16,
	remoteAddr string,
	remotePort int,
	flowID string,
) bool {
	if !handler.opts.DNSHardening || qname == "" {
		return false
	}

	reason := checkExfilQuery(qname, qtype)
	if reason == "" {
		return false
	}

	enforce := !handler.opts.AuditMode && !handler.opts.LearningMode

	if lg != nil {
		action := "BLOCKED"
		if !enforce {
			action = "AUDIT"
		}

		fields := handler.dnsLogFields(action, qname, qtype, remoteAddr, remotePort, flowID)
		fields = append(fields, "reason", reason, "note", "dns-hardening")
		lg.Warn("dns.hardening", fields...)
	}

	if !enforce {
		return false
	}

	handler.respondWithError(writer, request, rcodeRefused)

	return true
}

// blockExfilResponse applies the anti-exfil answer checks. Returns true when the
// response was replaced with SERVFAIL.
func (handler *dnsHandler) blockExfilResponse(
	lg *slog.Logger,
	writer dnsWriter,
	request *dnsQuery,
	resp *dnsReply,
	qname string,
	qtype uint16,
	remoteAddr string,
	remotePort int,
	flowID string,
) bool {
	if !handler.opts.DNSHardening {
		return false
	}

	reason := checkExfilResponse(resp)
	if reason == "" {
		return false
	}

	enforce := !handler.opts.AuditMode && !handler.opts.LearningMode

	if lg != nil {
		action := "BLOCKED"
		if !enforce {
			action = "AUDIT"
		}

		fields := handler.dnsLogFields(action, qname, qtype, remoteAddr, remotePort, flowID)
		fields = append(fields, "reason", reason, "note", "dns-hardening")
		lg.Warn("dns.hardening", fields...)
	}

	if !enforce {
		return false
	}

	handler.respondWithError(writer, request, rcodeServerFailure)

	return true
}

// dnsLogFields builds the shared decision-log fields for DNS queries. BLOCKED
// records are flagged for alerting; ALLOWED/AUDIT records are not.
func (handler *dnsHandler) dnsLogFields(
	action, qname string,
	qtype uint16,
	remoteAddr string,
	remotePort int,
	flowID string,
) []any {
	const fieldCap = 24

	fields := make([]any, 0, fieldCap)
	fields = append(fields,
		"component", "dns",
		"action", action,
		"host", qname,
		"qname", qname,
		"qtype", typeString(qtype),
		"source_ip", remoteAddr,
		"source_port", remotePort,
		"flow_id", flowID,
	)

	if handler.opts.Mode != "" {
		fields = append(fields, "mode", handler.opts.Mode)
	}

	if action == actions.ActionBlocked {
		fields = append(fields, actions.KeyAlert, true)
	}

	return fields
}

// logAuditedQuery logs a would-be-blocked query that audit mode resolves anyway.
func (handler *dnsHandler) logAuditedQuery(
	lg *slog.Logger,
	qname string,
	qtype uint16,
	remoteAddr string,
	remotePort int,
	flowID string,
) {
	if lg == nil {
		return
	}

	fields := handler.dnsLogFields("AUDIT", qname, qtype, remoteAddr, remotePort, flowID)
	fields = append(fields, "note", "would-be-blocked")
	lg.Warn("dns.audit", fields...)
}

// handleNotPermitted handles a query whose domain is not allowlisted. For A/AAAA
// it first tries the IP allowlist (resolve and keep only allowlisted IPs); if
// that does not apply it sinkholes. Other query types get NXDOMAIN.
func (handler *dnsHandler) handleNotPermitted(
	lg *slog.Logger,
	writer dnsWriter,
	request *dnsQuery,
	qname string,
	qtype uint16,
	remoteAddr string,
	remotePort int,
	flowID string,
	allow *hostMatcher,
) {
	if handler.expandsAnAllowedName(qname, allow) {
		handler.respondWithError(writer, request, rcodeNameError)

		return
	}

	enforce := (qtype == typeA || qtype == typeAAAA)
	if !enforce {
		handler.handleBlockedNonEnforcedType(lg, writer, request, qname, qtype, remoteAddr, remotePort, flowID)

		return
	}

	// Domain is not allowlisted, but it may resolve to an allowlisted IP; if so,
	// respond with only those IPs.
	if handler.resolveViaIPAllowlist(lg, writer, request, qname, qtype, remoteAddr, remotePort, flowID) {
		return
	}

	handler.handleBlockedEnforcedType(lg, writer, request, qname, qtype, remoteAddr, remotePort, flowID)
}

// handleBlockedEnforcedType handles blocked A/AAAA queries by responding with a sinkhole address.
func (handler *dnsHandler) handleBlockedEnforcedType(
	lg *slog.Logger,
	writer dnsWriter,
	request *dnsQuery,
	qname string,
	qtype uint16,
	remoteAddr string,
	remotePort int,
	flowID string,
) {
	if lg != nil {
		fields := handler.dnsLogFields("BLOCKED", qname, qtype, remoteAddr, remotePort, flowID)
		fields = append(fields, "note", "sinkholed-not-allowlisted")
		lg.Warn("dns.blocked", fields...)
	}

	message := request.reply(rcodeSuccess)
	message.answers = sinkholeAnswer(request.question.wire, qtype, handler.blockedTTL())

	_ = writer.Reply(message)
}

func (handler *dnsHandler) blockedTTL() uint32 {
	if handler.opts.BlockedTTL == 0 {
		return DefaultBlockedTTL
	}

	return handler.opts.BlockedTTL
}

// sinkholeAnswer builds the zero-address record (0.0.0.0 / ::) used to sinkhole
// an A/AAAA query without leaking a real IP.
func sinkholeAnswer(name []byte, qtype uint16, ttl uint32) []dnsRR {
	switch qtype {
	case typeA:
		return []dnsRR{{name: name, rdata: make([]byte, net.IPv4len), ttl: ttl, rtype: typeA, class: classINET}}
	case typeAAAA:
		return []dnsRR{{name: name, rdata: make([]byte, net.IPv6len), ttl: ttl, rtype: typeAAAA, class: classINET}}
	default:
		return nil
	}
}

// handleBlockedNonEnforcedType handles blocked non-A/AAAA queries by responding with NXDOMAIN.
func (handler *dnsHandler) handleBlockedNonEnforcedType(
	lg *slog.Logger,
	writer dnsWriter,
	request *dnsQuery,
	qname string,
	qtype uint16,
	remoteAddr string,
	remotePort int,
	flowID string,
) {
	if lg != nil {
		fields := handler.dnsLogFields("BLOCKED", qname, qtype, remoteAddr, remotePort, flowID)
		fields = append(fields, "note", "nxdomain")
		lg.Warn("dns.blocked", fields...)
	}

	handler.respondWithError(writer, request, rcodeNameError)
}

// handleAllowedRequest forwards an allowed query. rules is nil for an audited one,
// which already logged AUDIT and must not enter the dns-strict resolved set.
func (handler *dnsHandler) handleAllowedRequest(
	lg *slog.Logger,
	writer dnsWriter,
	request *dnsQuery,
	qname string,
	qtype uint16,
	remoteAddr string,
	remotePort int,
	flowID string,
	rules *ruleSet,
) {
	fullyPermitted := rules != nil

	resp, err := handler.forward(request, remoteAddr)
	if err != nil {
		if lg != nil {
			lg.Warn("dns.upstream_error",
				"component", "dns",
				"action", "ERROR",
				"qname", qname,
				"qtype", typeString(qtype),
				"err", err.Error(),
				"source_ip", remoteAddr,
				"source_port", remotePort,
			)
		}

		handler.respondWithError(writer, request, rcodeServerFailure)

		return
	}

	if handler.blockExfilResponse(lg, writer, request, resp, qname, qtype, remoteAddr, remotePort, flowID) {
		return
	}

	// dns-strict: push the resolved IPs into the kernel set BEFORE the client sees
	// the answer, so its immediate connect doesn't race the set update.
	if fullyPermitted && handler.opts.OnResolved != nil {
		openings := rules.openings(qname)
		handler.reportResolvedIPs(lg, request, resp, qname, openings)

		if limit, ok := grantedTTL(openings, time.Now()); ok {
			resp = resp.withAnswerTTLsCapped(limit)
		}
	}

	if lg != nil && fullyPermitted {
		fields := handler.dnsLogFields("ALLOWED", qname, qtype, remoteAddr, remotePort, flowID)
		fields = append(fields, "rcode", rcodeString(resp.rcode))
		lg.Info("dns.allowed", fields...)
	}

	_ = writer.Reply(relayReply(request, resp))
}

// relayReply passes an upstream reply on whole, under the client's ID.
func relayReply(request *dnsQuery, resp *dnsReply) *dnsResponse {
	msg := append([]byte(nil), resp.msg...)
	binary.BigEndian.PutUint16(msg, request.id)

	return &dnsResponse{
		question: request.question, answers: nil, relayed: msg, opt: resp.opt, id: request.id, flags: resp.flags,
	}
}

// resolveViaIPAllowlist answers a non-allowlisted domain with only its allowlisted
// answer IPs, or false to sinkhole. It never widens the dns-strict resolved set.
func (handler *dnsHandler) resolveViaIPAllowlist(
	lg *slog.Logger,
	writer dnsWriter,
	request *dnsQuery,
	qname string,
	qtype uint16,
	remoteAddr string,
	remotePort int,
	flowID string,
) bool {
	if handler.ipAllow == nil || handler.ipAllow.len() == 0 {
		return false
	}

	resp, err := handler.forward(request, remoteAddr)
	if err != nil || resp == nil {
		return false
	}

	if handler.blockExfilResponse(lg, writer, request, resp, qname, qtype, remoteAddr, remotePort, flowID) {
		return true
	}

	kept := handler.filterToAllowlistedIPs(resp)
	if len(kept) == 0 {
		// No allowlisted IP for this record type. The domain may still be reachable
		// via the other family, so answer the sinkhole without a BLOCKED alert.
		if handler.siblingResolvesToAllowlistedIP(qname, qtype, remoteAddr) {
			handler.answerSinkholeSibling(lg, writer, request, qname, qtype, remoteAddr, remotePort, flowID)

			return true
		}

		return false
	}

	reply := request.reply(rcodeSuccess)
	reply.answers = kept

	if lg != nil {
		fields := handler.dnsLogFields("ALLOWED", qname, qtype, remoteAddr, remotePort, flowID)
		fields = append(fields, "note", "ip-allowlisted")
		lg.Info("dns.allowed", fields...)
	}

	_ = writer.Reply(reply)

	return true
}

// siblingResolvesToAllowlistedIP reports whether qname reaches an allowlisted IP in
// the other address family, so a per-family sinkhole raises no false BLOCKED alert.
func (handler *dnsHandler) siblingResolvesToAllowlistedIP(qname string, qtype uint16, source string) bool {
	sibling := siblingQtype(qtype)
	if sibling == 0 {
		return false
	}

	req := &dnsQuery{
		question: &dnsQuestion{name: qname + ".", wire: nameWire(qname), qtype: sibling, class: classINET},
		opt:      nil,
		id:       0,
		flags:    flagRD,
	}

	resp, err := handler.forward(req, source)
	if err != nil || resp == nil {
		return false
	}

	return len(handler.filterToAllowlistedIPs(resp)) > 0
}

func siblingQtype(qtype uint16) uint16 {
	switch qtype {
	case typeA:
		return typeAAAA
	case typeAAAA:
		return typeA
	default:
		return 0
	}
}

// answerSinkholeSibling returns the zero-address sinkhole, not an empty NODATA answer:
// a positive answer stops the resolver walking its search list and alerting spuriously.
func (handler *dnsHandler) answerSinkholeSibling(
	lg *slog.Logger,
	writer dnsWriter,
	request *dnsQuery,
	qname string,
	qtype uint16,
	remoteAddr string,
	remotePort int,
	flowID string,
) {
	if lg != nil {
		fields := handler.dnsLogFields("ALLOWED", qname, qtype, remoteAddr, remotePort, flowID)
		fields = append(fields, "note", "ip-allowlisted-other-family")
		lg.Info("dns.allowed", fields...)
	}

	message := request.reply(rcodeSuccess)
	message.answers = sinkholeAnswer(request.question.wire, qtype, handler.blockedTTL())

	_ = writer.Reply(message)
}

// filterToAllowlistedIPs keeps only allowlisted A/AAAA records, preserving the CNAME
// chain resolvers need. Returns nil when none are, so the caller sinkholes.
func (handler *dnsHandler) filterToAllowlistedIPs(resp *dnsReply) []dnsRR {
	var addrs, cnames []dnsRR

	for _, record := range resp.records {
		switch {
		case record.ip == nil:
			cnames = append(cnames, record.rr)
		case handler.ipAllow.contains(record.ip):
			addrs = append(addrs, record.rr)
		}
	}

	if len(addrs) == 0 {
		return nil
	}

	return append(cnames, addrs...)
}

// reportResolvedIPs hands the addresses dns-strict may open to the OnResolved hook,
// once for each opening the rules that allowed qname give it.
func (handler *dnsHandler) reportResolvedIPs(
	lg *slog.Logger, request *dnsQuery, resp *dnsReply, qname string, openings []opening,
) {
	if handler.opts.OnResolved == nil || resp == nil {
		return
	}

	ips, ttl, refused := strictAnswerIPs(request, resp, handler.ipAllow)

	if lg != nil {
		for _, r := range refused {
			lg.Warn("dns.resolved_ip_refused", "component", "dns", "qname", qname, "ip", r.ip, "reason", r.reason)
		}
	}

	if len(ips) == 0 {
		return
	}

	if lg != nil {
		lg.Debug("dns.resolved_ips", "qname", qname, "ips", ips, "ttl", ttl)
	}

	for _, o := range openings {
		handler.opts.OnResolved(ips, ttl, o.rules, o.until)
	}
}

// markedDialer bypasses the local redirect rules for upstream DNS traffic.
func (handler *dnsHandler) markedDialer() *net.Dialer {
	return newMarkedDialer(handler.timeout)
}

// selectedUpstreams prefers the policy document; a non-nil empty slice selects discovery.
func selectedUpstreams(opts Options) []string {
	if opts.DNSUpstreams == nil {
		return defaultUpstreamsFromEnv()
	}

	if len(opts.DNSUpstreams) == 0 {
		return discoveredUpstreams()
	}

	return opts.DNSUpstreams
}

// defaultUpstreamsFromEnv reads DNS_UPSTREAMS, else discovers the resolver.
func defaultUpstreamsFromEnv() []string {
	if v := strings.TrimSpace(os.Getenv("DNS_UPSTREAMS")); v != "" {
		parts := strings.Split(v, ",")

		out := make([]string, 0, len(parts))

		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				out = append(out, p)
			}
		}

		if len(out) > 0 {
			return out
		}
	}

	return discoveredUpstreams()
}
