//go:build linux

// Package filter provides network filtering utilities.
package filter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/g0lab/g0efilter/agent/actions"
	"github.com/g0lab/g0efilter/agent/flow"
	"github.com/g0lab/g0efilter/agent/netutil"
	"github.com/g0lab/g0efilter/agent/policy"
	"github.com/g0lab/g0efilter/agent/recovery"
	"golang.org/x/net/idna"
	"golang.org/x/sys/unix"
)

const (
	// DefaultBlockedTTL is the TTL, in seconds, of a sinkhole answer unless configured.
	DefaultBlockedTTL     = 60
	connectionReadTimeout = 5 * time.Second // Timeout for initial connection reads

	acceptBackoffInitial = 5 * time.Millisecond
	acceptBackoffMax     = 1 * time.Second

	// Component names for logging.
	componentHTTPS = "https"
	componentHTTP  = "http"
)

var (
	errListenAddrEmpty = errors.New("listenAddr cannot be empty")
	errUpstreamSilent  = errors.New("upstream ended the connection without sending anything")
)

// Options contains configuration for network filtering.
type Options struct {
	// DNSUpstreams overrides DNS_UPSTREAMS. A non-nil empty slice selects discovery.
	DNSUpstreams []string
	ListenAddr   string
	DialTimeout  int // ms
	// IdleTimeout is applied as a single deadline at connect time, so it is a
	// maximum connection lifetime rather than a true idle timeout (ms; 0 = none).
	IdleTimeout int
	MaxConns    int // max concurrent connections per listener (0 = unlimited)
	DropWithRST bool
	Logger      *slog.Logger

	// DefaultAllow inverts the policy stance: traffic passes unless it matches
	// Denylist, with the allowlist acting as an explicit override.
	DefaultAllow bool
	Denylist     []string

	// DenyIPs is the policy IP/CIDR denylist. Enforcement lives in nftables; the
	// filter only consults it so learning never records a denied address.
	DenyIPs []string

	// AllowIPs is the policy IP/CIDR allowlist. In DNS mode it lets a domain that
	// is not domain-allowlisted still resolve when it points at an allowlisted IP,
	// matching HTTPS mode's connection-time IP allowance.
	AllowIPs []string

	// LearningMode never blocks; hosts/IPs not already covered by the allowlist
	// are reported through OnLearn so they can be recorded in the policy.
	LearningMode bool
	OnLearn      func(kind, value string) // kind is "domain" or "ip"

	// OnResolved receives the A/AAAA addresses from each allowed DNS answer
	// (dns-strict mode) so they can be pushed into the kernel's resolved set
	// before the response reaches the client. rules carries the protocol/port
	// constraints that apply to the answer; empty means unconstrained. A non-zero
	// until is when the grant that allowed the answer lapses, which the entries
	// must not outlive. One answer may report several times, once per opening.
	OnResolved func(ips []string, ttl uint32, rules []policy.DomainRule, until time.Time)

	// OnListening, if set, is called once the DNS proxy's UDP and TCP sockets
	// are both listening.
	OnListening func()

	// BlockedTTL is the TTL, in seconds, of the sinkhole answer to a refused
	// A/AAAA query. Zero keeps the default.
	BlockedTTL uint32

	// current is the allowlist a later request on an open HTTP connection meets, or false
	// once another policy has replaced this proxy.
	current func() (*hostMatcher, bool)

	// Mode labels decision records with the filter mode.
	Mode string

	// AuditMode is dry-run enforcement: traffic that would be blocked is logged
	// with the AUDIT action and allowed through, so a policy's impact can be
	// previewed before enforcing it.
	AuditMode bool

	// DNSHardening enables anti-exfil checks in the DNS proxy: qname/label length
	// caps, NULL/oversized-TXT response rejection, and per-source rate limiting.
	// Under audit/learning mode violations are logged but not blocked (except the
	// rate limit, which protects the proxy itself).
	DNSHardening bool

	// DNSRateQPS/DNSRateBurst override the per-source DNS hardening bucket.
	DNSRateQPS   int
	DNSRateBurst int

	// denyMatcher avoids rebuilding Denylist matching state per connection.
	denyMatcher *hostMatcher

	// originalDst and dial replace SO_ORIGINAL_DST and the marked dialer on the HTTP
	// path, so a test can drive handleHTTP over a connection no REDIRECT produced.
	originalDst func(*net.TCPConn) (string, error)
	dial        func(target string) (net.Conn, error)

	// drainLimit replaces defaultDrainLimit, so a test need not wait out the real bound.
	drainLimit time.Duration
}

// audited reports whether a non-permitted host should pass anyway under audit mode.
func audited(permitted bool, opts Options) bool {
	return !permitted && opts.AuditMode
}

// normalizeDomain converts a domain to lowercase ASCII form. Regex patterns pass through untouched.
func normalizeDomain(domain string) string {
	domain = strings.TrimSpace(domain)
	if policy.IsRegexPattern(domain) {
		return domain
	}

	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if domain == "*" {
		return domain
	}

	// idna refuses '*', so a leading "*." is set aside: left in Unicode, it would match no host.
	name, wildcard := strings.CutPrefix(domain, "*.")

	ascii, err := idna.Lookup.ToASCII(name)
	if err != nil {
		return domain
	}

	if wildcard {
		return "*." + ascii
	}

	return ascii
}

// NormalizePatterns pre-normalizes a list of domain patterns for use with allowedHost.
func NormalizePatterns(patterns []string) []string {
	out := make([]string, len(patterns))
	for i, p := range patterns {
		out[i] = normalizeDomain(p)
	}

	return out
}

// regexCache holds compiled /regex/ and wildcard patterns. Patterns come from the
// validated policy file, so the cache is bounded by policy size. Regex keys start
// with '/' and wildcard keys don't, so the two kinds cannot collide.
var regexCache sync.Map //nolint:gochecknoglobals

func cachedCompile(pattern string, compile func(string) (*regexp.Regexp, error)) *regexp.Regexp {
	if cached, ok := regexCache.Load(pattern); ok {
		re, _ := cached.(*regexp.Regexp)

		return re
	}

	re, err := compile(pattern)
	if err != nil {
		re = nil
	}

	regexCache.Store(pattern, re)

	return re
}

type compiledPattern struct {
	re *regexp.Regexp
	// required, when set, is a literal the host must contain before the regex is
	// tried: a sound pre-filter, since a match implies the literal is present.
	required string
}

type hostMatcher struct {
	matchAll bool
	exact    map[string]struct{}
	suffixes map[string]struct{} // ".domain.com" for a *.domain.com pattern
	regexes  []compiledPattern
}

// newMatcher sorts patterns into fast-match buckets, mirroring matchPattern's categories.
func newMatcher(patterns []string) *hostMatcher {
	m := &hostMatcher{
		matchAll: false,
		exact:    make(map[string]struct{}, len(patterns)),
		suffixes: make(map[string]struct{}),
		regexes:  nil,
	}

	for _, p := range patterns {
		p = normalizeDomain(p)

		switch {
		case p == "*":
			m.matchAll = true
		case policy.IsRegexPattern(p):
			if re := cachedCompile(p, policy.CompileDomainPattern); re != nil {
				m.regexes = append(m.regexes, compiledPattern{re: re, required: ""})
			}
		case strings.HasPrefix(p, "*.") && !strings.Contains(p[2:], "*"):
			m.suffixes[p[1:]] = struct{}{} // ".domain.com"
		case strings.Contains(p, "*"):
			if re := cachedCompile(p, policy.CompileWildcardPattern); re != nil {
				m.regexes = append(m.regexes, compiledPattern{re: re, required: longestLiteralChunk(p)})
			}
		default:
			m.exact[p] = struct{}{}
		}
	}

	return m
}

func (m *hostMatcher) allows(host string) bool {
	host = normalizeDomain(host)

	if m.matchAll {
		return true
	}

	if _, ok := m.exact[host]; ok {
		return true
	}

	if m.suffixAllows(host) {
		return true
	}

	for _, cp := range m.regexes {
		if cp.required != "" && !strings.Contains(host, cp.required) {
			continue
		}

		if cp.re.MatchString(host) {
			return true
		}
	}

	return false
}

// longestLiteralChunk returns the longest literal run between '*'s; any matching host must contain it.
func longestLiteralChunk(pattern string) string {
	longest := ""
	for chunk := range strings.SplitSeq(pattern, "*") {
		if len(chunk) > len(longest) {
			longest = chunk
		}
	}

	return strings.ToLower(longest)
}

// suffixAllows matches host against *.domain.com suffixes by walking its
// dot-suffixes, so cost is the label count, not the number of suffixes.
func (m *hostMatcher) suffixAllows(host string) bool {
	if len(m.suffixes) == 0 {
		return false
	}

	// Start at 1: a *.domain.com match needs at least one label before the dot,
	// so a leading dot (host == ".domain.com") must not match.
	for i := 1; i < len(host); i++ {
		if host[i] != '.' {
			continue
		}

		if _, ok := m.suffixes[host[i:]]; ok {
			return true
		}
	}

	return false
}

// allowedHost checks if a host matches allowlist patterns. Hot paths hold a
// pre-built hostMatcher instead; this form exists for one-off checks and tests.
func allowedHost(host string, allowlist []string) bool {
	return newMatcher(allowlist).allows(host)
}

// constraintsFor returns host's constraints among rules with normalized patterns, and
// whether any covers it. An unconstrained match returns none: the broader entry wins.
func constraintsFor(host string, rules []policy.DomainRule) ([]policy.DomainRule, bool) {
	host = normalizeDomain(host)

	var matched []policy.DomainRule

	for _, r := range rules {
		if !matchPattern(host, r.Pattern) {
			continue
		}

		if !r.Constrained() {
			return nil, true
		}

		matched = append(matched, r)
	}

	return matched, len(matched) > 0
}

// matchPattern matches a normalized host against one exact, wildcard, or /regex/ pattern.
func matchPattern(host, pattern string) bool {
	if pattern == "*" {
		return true
	}

	switch {
	case policy.IsRegexPattern(pattern):
		re := cachedCompile(pattern, policy.CompileDomainPattern)

		return re != nil && re.MatchString(host)
	case strings.HasPrefix(pattern, "*.") && !strings.Contains(pattern[2:], "*"):
		suffix := pattern[1:] // e.g. ".google.com"

		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	case strings.Contains(pattern, "*"):
		// Mid-name wildcards, e.g. sub.*.sub.domain.com
		re := cachedCompile(pattern, policy.CompileWildcardPattern)

		return re != nil && re.MatchString(host)
	default:
		return host == pattern
	}
}

// hostPermittedBy applies learning/default-allow/default-deny policy for a host.
func hostPermittedBy(host string, allow *hostMatcher, opts Options) bool {
	if opts.LearningMode {
		return true
	}

	if !opts.DefaultAllow {
		return host != "" && allow.allows(host)
	}

	if host == "" || allow.allows(host) {
		return true
	}

	return !denyMatcherFor(opts).allows(host)
}

// denyMatcherFor prefers the matcher the Serve entrypoints prebuild, falling back
// to one built on the spot for one-off checks and tests.
func denyMatcherFor(opts Options) *hostMatcher {
	if opts.denyMatcher != nil {
		return opts.denyMatcher
	}

	return newMatcher(opts.Denylist)
}

// hostPermitted is the []string form of hostPermittedBy, for one-off checks and tests.
func hostPermitted(host string, allowlist []string, opts Options) bool {
	return hostPermittedBy(host, newMatcher(allowlist), opts)
}

// maybeLearnHostBy reports a host to the learning callback when it is not already allowlisted.
func maybeLearnHostBy(host string, allow *hostMatcher, opts Options) {
	if !opts.LearningMode || opts.OnLearn == nil || host == "" {
		return
	}

	if allow.allows(host) {
		return
	}

	// Learning writes into the allowlist, which overrides the denylist, so
	// recording a denied host would silently undo the deny for good. Learning
	// still never blocks it - it just is not written to the policy.
	if denyMatcherFor(opts).allows(host) {
		return
	}

	opts.OnLearn("domain", host)
}

// maybeLearnHost is the []string form of maybeLearnHostBy, for one-off checks and tests.
func maybeLearnHost(host string, allowlist []string, opts Options) {
	maybeLearnHostBy(host, newMatcher(allowlist), opts)
}

// maybeLearnIP reports a destination IP to the learning callback (used when no
// domain identifier is available for the connection).
func maybeLearnIP(destIP string, opts Options) {
	if !opts.LearningMode || opts.OnLearn == nil || destIP == "" {
		return
	}

	// Same reasoning as maybeLearnHostBy: never allowlist an explicitly denied
	// address. CIDR entries mean this needs the parsed form, not a string compare.
	if len(opts.DenyIPs) > 0 && newIPAllowlist(opts.DenyIPs).contains(net.ParseIP(destIP)) {
		return
	}

	opts.OnLearn("ip", destIP)
}

// newDialerFromOptions creates a network dialer with the timeout from Options and SO_MARK set to bypass iptables.
func newDialerFromOptions(opts Options) *net.Dialer {
	return newMarkedDialer(time.Duration(opts.DialTimeout) * time.Millisecond)
}

// timeoutFromOptions returns the dial timeout from Options, or defaultTimeout if not configured.
func timeoutFromOptions(opts Options, defaultTimeout time.Duration) time.Duration {
	if opts.DialTimeout <= 0 {
		return defaultTimeout
	}

	return time.Duration(opts.DialTimeout) * time.Millisecond
}

// newMarkedDialer creates a network dialer with SO_MARK set to bypass iptables REDIRECT rules.
func newMarkedDialer(dialTimeout time.Duration) *net.Dialer {
	return netutil.MarkedDialer(dialTimeout)
}

// setConnTimeouts caps a connection's lifetime: it sets a single absolute
// deadline on both ends, not a refreshing idle timeout. 0 disables the cap.
func setConnTimeouts(conn net.Conn, backend net.Conn, opts Options) {
	if opts.IdleTimeout > 0 {
		timeout := time.Duration(opts.IdleTimeout) * time.Millisecond
		_ = conn.SetDeadline(time.Now().Add(timeout))
		_ = backend.SetDeadline(time.Now().Add(timeout))
	}
}

// bidirectionalCopy copies data both ways, using zero-copy splice when possible. Its
// error is an upstream that ended the connection without sending a byte.
func bidirectionalCopy(conn net.Conn, backend net.Conn, reader io.Reader, opts Options) error {
	return relayBothWays(conn, backend, opts, func() error {
		// Check if we can use the splice optimization (reader is *bytes.Buffer).
		buf, ok := reader.(*bytes.Buffer)
		if !ok {
			// For other reader types (e.g., bufio.Reader), use standard copy.
			_, _ = io.Copy(backend, reader)

			return nil
		}

		// Copy peeked bytes first, then the rest directly to enable splice(2).
		_, err := io.Copy(backend, buf)
		_, _ = io.Copy(backend, conn)

		return err //nolint:wrapcheck // only its presence matters
	})
}

// bidirectionalCopyWithBufferedReader is bidirectionalCopy for a client whose first
// bytes sit in br: it flushes those, then splices.
func bidirectionalCopyWithBufferedReader(conn net.Conn, backend net.Conn, br *bufio.Reader, opts Options) error {
	return relayBothWays(conn, backend, opts, func() error {
		var err error

		// First, copy any data already buffered by bufio.Reader.
		if br.Buffered() > 0 {
			buffered := make([]byte, br.Buffered())
			_, _ = io.ReadFull(br, buffered)
			_, err = backend.Write(buffered)
		}
		// Then copy rest directly from conn to enable splice(2) on Linux.
		_, _ = io.Copy(backend, conn)

		return err //nolint:wrapcheck // only its presence matters
	})
}

// relayBothWays runs forward, the client's direction, in the caller's goroutine to save
// one. forward ends when the client does; its error is an upstream refusing first bytes.
func relayBothWays(conn net.Conn, backend net.Conn, opts Options, forward func() error) error {
	var (
		clientDone atomic.Bool
		silent     error
	)

	done := make(chan struct{})

	go func() {
		defer close(done)
		defer recovery.Guard(opts.Logger, "copy")

		sent, err := io.Copy(conn, backend)
		if sent == 0 && !clientDone.Load() {
			silent = silentUpstream(err)
		}

		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	// Set before the FIN below, so an upstream closing in answer to it is no failure.
	clientDone.Store(forward() == nil)

	if btc, ok := backend.(*net.TCPConn); ok {
		_ = btc.CloseWrite()
	}

	<-done

	return silent
}

// silentUpstream names how an upstream that sent nothing ended, or is nil when the
// connection's own deadline or a client that had gone ended it instead.
func silentUpstream(err error) error {
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, unix.EPIPE):
		return nil
	case err == nil, errors.Is(err, io.EOF):
		return errUpstreamSilent
	default:
		return fmt.Errorf("%w: %w", errUpstreamSilent, err)
	}
}

const (
	soOriginalDst   = 80 // from linux/netfilter_ipv4.h (SO_ORIGINAL_DST)
	soOriginalDstV6 = 80 // from linux/netfilter_ipv6.h (IP6T_SO_ORIGINAL_DST)
)

// originalDstTCP retrieves the original destination address before iptables REDIRECT using SO_ORIGINAL_DST.
// Supports both IPv4 (AF_INET) and IPv6 (AF_INET6) connections.
func originalDstTCP(conn *net.TCPConn) (string, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return "", fmt.Errorf("syscallconn: %w", err)
	}

	var (
		out     string
		ctrlErr error
	)

	err = raw.Control(func(fd uintptr) {
		// Try IPv4 first
		out, ctrlErr = getOriginalDstV4(fd)
		if ctrlErr == nil {
			return
		}

		// Fall back to IPv6
		out, ctrlErr = getOriginalDstV6(fd)
	})
	if err != nil {
		return "", fmt.Errorf("raw.Control failed: %w", err)
	}

	if ctrlErr != nil {
		return "", fmt.Errorf("getsockopt failed: %w", ctrlErr)
	}

	return out, nil
}

// isSelfConnection reports a connection that was never redirected: its original
// destination is the proxy's own listener, and forwarding it would loop forever.
func isSelfConnection(conn net.Conn, tc *net.TCPConn) bool {
	orig, err := originalDstTCP(tc)
	if err != nil {
		return false
	}

	return orig == conn.LocalAddr().String()
}

// getsockoptDst performs a SYS_GETSOCKOPT syscall to retrieve a raw socket address option.
func getsockoptDst(fd, level, opt uintptr, p unsafe.Pointer, optlen *uint32) error { // #nosec G103
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT,
		fd,
		level,
		opt,
		uintptr(p),                      // #nosec G103
		uintptr(unsafe.Pointer(optlen)), // #nosec G103
		0)
	if errno != 0 {
		return fmt.Errorf("level %d opt %d: %w", level, opt, errno)
	}

	return nil
}

// buildHostPort converts raw address bytes and a network-byte-order port into a host:port string.
func buildHostPort(addrBytes []byte, port uint16) string {
	p := int(binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&port))[:])) // #nosec G103

	return net.JoinHostPort(net.IP(addrBytes).String(), strconv.Itoa(p))
}

// getOriginalDstV4 retrieves the original IPv4 destination via SO_ORIGINAL_DST.
func getOriginalDstV4(fd uintptr) (string, error) {
	var sa unix.RawSockaddrInet4

	optlen := uint32(unsafe.Sizeof(sa))

	err := getsockoptDst(fd, uintptr(unix.SOL_IP), uintptr(soOriginalDst), unsafe.Pointer(&sa), &optlen) // #nosec G103
	if err != nil {
		return "", err
	}

	if optlen < uint32(unsafe.Sizeof(sa)) {
		return "", syscall.EINVAL
	}

	if sa.Family != unix.AF_INET {
		return "", syscall.EAFNOSUPPORT
	}

	return buildHostPort(sa.Addr[:], sa.Port), nil
}

// getOriginalDstV6 retrieves the original IPv6 destination via IP6T_SO_ORIGINAL_DST.
func getOriginalDstV6(fd uintptr) (string, error) {
	var sa unix.RawSockaddrInet6

	optlen := uint32(unsafe.Sizeof(sa))

	err := getsockoptDst(fd, uintptr(unix.SOL_IPV6), uintptr(soOriginalDstV6), unsafe.Pointer(&sa), &optlen) // #nosec G103
	if err != nil {
		return "", err
	}

	if optlen < uint32(unsafe.Sizeof(sa)) {
		return "", syscall.EINVAL
	}

	if sa.Family != unix.AF_INET6 {
		return "", syscall.EAFNOSUPPORT
	}

	return buildHostPort(sa.Addr[:], sa.Port), nil
}

// parseHostPort splits a "host:port" string into host and port, returning the input as host and 0 on error.
func parseHostPort(s string) (string, int) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return s, 0
	}

	portInt, _ := strconv.Atoi(portStr)

	return host, portInt
}

// sourceAddr extracts the remote client's IP address and port from a connection.
func sourceAddr(conn net.Conn) (string, int) {
	if conn == nil || conn.RemoteAddr() == nil {
		return "", 0
	}

	host, port, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err == nil {
		portInt, _ := strconv.Atoi(port)

		return host, portInt
	}

	return conn.RemoteAddr().String(), 0
}

// EmitSynthetic emits a synthetic nflog event for a TCP redirect and marks the flow to suppress duplicates.
func EmitSynthetic(logger *slog.Logger, component string, conn net.Conn, target string) string {
	if logger == nil || target == "" {
		return ""
	}

	destIP, destPort := parseHostPort(target)
	sourceIP, sourcePort := sourceAddr(conn)

	flowID := flow.ID(sourceIP, sourcePort, destIP, destPort, "tcp")
	logger.Debug("nflog.synthetic",
		"component", component,
		"action", actions.ActionRedirected,
		"protocol", "TCP",
		"prefix", "redirected",
		"source_ip", sourceIP,
		"source_port", sourcePort,
		"destination_ip", destIP,
		"destination_port", destPort,
		"src", sourceIP+":"+strconv.Itoa(sourcePort),
		"dst", destIP+":"+strconv.Itoa(destPort),
		"flow_id", flowID,
	)
	flow.MarkSynthetic(flowID)

	return flowID
}

// EmitSyntheticUDP emits a synthetic nflog event for a UDP redirect (DNS) and marks the flow to suppress duplicates.
func EmitSyntheticUDP(logger *slog.Logger, component, sourceIP string, sourcePort int, dst string) string {
	if logger == nil || dst == "" {
		return ""
	}

	destIP, destPort := parseHostPort(dst)
	flowID := flow.ID(sourceIP, sourcePort, destIP, destPort, "udp")
	logger.Debug("nflog.synthetic",
		"component", component,
		"action", actions.ActionRedirected,
		"protocol", "UDP",
		"prefix", "dns_redirected",
		"source_ip", sourceIP,
		"source_port", sourcePort,
		"destination_ip", destIP,
		"destination_port", destPort,
		"src", sourceIP+":"+strconv.Itoa(sourcePort),
		"dst", dst,
		"flow_id", flowID,
	)
	flow.MarkSynthetic(flowID)

	return flowID
}

// serveTCP listens on a TCP address and handles each connection by calling the provided handler function.
func serveTCP(
	ctx context.Context,
	listenAddr string,
	logger *slog.Logger,
	handler func(net.Conn, *hostMatcher, Options) error,
	rules *Rules,
	opts Options,
	protocol string,
) error {
	if listenAddr == "" {
		return errListenAddrEmpty
	}

	lc := &net.ListenConfig{}

	ln, err := lc.Listen(ctx, "tcp", listenAddr)
	if err != nil {
		if logger != nil {
			logger.Error("tcp.listen_error", "addr", listenAddr, "err", err.Error())
		}

		return fmt.Errorf("failed to listen on %s: %w", listenAddr, err)
	}

	if logger != nil {
		logger.Info(protocol+".filter_listen", "addr", listenAddr)
	}

	stopped := make(chan struct{})
	closed := make(chan struct{})

	go func() {
		defer close(closed)

		select {
		case <-ctx.Done():
		case <-stopped:
		}

		_ = ln.Close()
	}()

	// Admission control: bound concurrent connections so a flood cannot exhaust
	// goroutines/FDs/memory. Full = backpressure (the accept loop waits).
	var sem chan struct{}
	if opts.MaxConns > 0 {
		sem = make(chan struct{}, opts.MaxConns)
	}

	acceptLoop(ctx, ln, logger, sem, handler, rules, opts, protocol)

	close(stopped)
	<-closed

	return nil
}

// acceptLoop accepts connections until the listener closes, dispatching each
// through the admission semaphore.
func acceptLoop(
	ctx context.Context,
	ln net.Listener,
	logger *slog.Logger,
	sem chan struct{},
	handler func(net.Conn, *hostMatcher, Options) error,
	rules *Rules,
	opts Options,
	protocol string,
) {
	backoff := time.Duration(0)

	for {
		conn, err := ln.Accept()
		if err != nil {
			next, retry := handleAcceptError(ctx, logger, err, backoff)
			if !retry {
				return
			}

			backoff = next

			continue
		}

		backoff = 0

		dispatchConn(ctx, sem, conn, handler, rules, opts, protocol)
	}
}

func handleAcceptError(
	ctx context.Context,
	logger *slog.Logger,
	err error,
	backoff time.Duration,
) (time.Duration, bool) {
	if ctx.Err() != nil {
		return 0, false
	}

	if errors.Is(err, net.ErrClosed) {
		if logger != nil {
			logger.Warn("tcp.listener_closed", "err", err.Error())
		}

		return 0, false
	}

	backoff = nextAcceptBackoff(backoff)

	if logger != nil {
		logger.Warn("tcp.accept_error", "err", err.Error(), "retry_in", backoff.String())
	}

	if !sleepCtx(ctx, backoff) {
		return 0, false
	}

	return backoff, true
}

func nextAcceptBackoff(current time.Duration) time.Duration {
	if current <= 0 {
		return acceptBackoffInitial
	}

	next := current * 2
	if next > acceptBackoffMax {
		return acceptBackoffMax
	}

	return next
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// dispatchConn runs handler for conn in a goroutine, respecting the admission
// semaphore (nil = unlimited). Acquiring before spawning applies backpressure.
func dispatchConn(
	ctx context.Context,
	sem chan struct{},
	conn net.Conn,
	handler func(net.Conn, *hostMatcher, Options) error,
	rules *Rules,
	opts Options,
	protocol string,
) {
	if sem != nil {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			_ = conn.Close()

			return
		}
	}

	allow := rules.load().allow

	go func() {
		defer recovery.Guard(opts.Logger, protocol)

		if sem != nil {
			defer func() { <-sem }()
		}

		defer func() { _ = conn.Close() }()

		_ = handler(conn, allow, opts)
	}()
}

// baseLogFields builds the shared decision-log fields for a component.
func baseLogFields(opts Options, component, action, host, sourceIP string, sourcePort int) []any {
	const fieldCap = 24 // room for dest/flow/proc fields appended by callers

	fields := make([]any, 0, fieldCap)
	fields = append(fields,
		"component", component,
		"action", action,
		"host", host,
		"source_ip", sourceIP,
		"source_port", sourcePort,
	)

	// COMPAT: https records named the SNI "https" before "host" was common to all.
	if component == componentHTTPS {
		fields = append(fields, componentHTTPS, host)
	}

	if opts.Mode != "" {
		fields = append(fields, "mode", opts.Mode)
	}

	return fields
}

// logAllowedConnection logs when a connection is allowed through the filter.
func logAllowedConnection(opts Options, component, target, identifier string, conn net.Conn) {
	if opts.Logger == nil {
		return
	}

	sourceIP, sourcePort := sourceAddr(conn)
	destIP, destPort := parseHostPort(target)
	flowID := flow.ID(sourceIP, sourcePort, destIP, destPort, "tcp")

	fields := baseLogFields(opts, component, actions.ActionAllowed, identifier, sourceIP, sourcePort)
	fields = append(fields,
		"protocol", "tcp",
		"destination_ip", destIP,
		"destination_port", destPort,
		"dst", net.JoinHostPort(destIP, strconv.Itoa(destPort)),
		"flow_id", flowID,
	)
	opts.Logger.Info(component+".allowed", fields...)
}

// logBlockedConnection logs when a connection is blocked by the filter.
func logBlockedConnection(
	opts Options, component, reason, identifier string, conn net.Conn, destIP string, destPort int,
) {
	logPolicyViolation(opts, component, actions.ActionBlocked, reason, identifier, conn, destIP, destPort)
}

// logAuditedConnection logs a would-be-blocked connection that audit mode let through.
func logAuditedConnection(
	opts Options, component, reason, identifier string, conn net.Conn, destIP string, destPort int,
) {
	logPolicyViolation(opts, component, actions.ActionAudit, reason, identifier, conn, destIP, destPort)
}

func logPolicyViolation(
	opts Options, component, action, reason, identifier string, conn net.Conn, destIP string, destPort int,
) {
	if opts.Logger == nil {
		return
	}

	sourceIP, sourcePort := sourceAddr(conn)

	fields := baseLogFields(opts, component, action, identifier, sourceIP, sourcePort)
	fields = append(fields, "reason", reason)

	if action == actions.ActionBlocked {
		fields = append(fields, actions.KeyAlert, true)
	}

	if destIP != "" {
		flowID := flow.ID(sourceIP, sourcePort, destIP, destPort, "tcp")
		fields = append(fields,
			"protocol", "tcp",
			"destination_ip", destIP,
			"destination_port", destPort,
			"dst", net.JoinHostPort(destIP, strconv.Itoa(destPort)),
			"flow_id", flowID,
		)
	}

	opts.Logger.Warn(component+"."+strings.ToLower(action), fields...)
}

// logdstConnDialError logs when connecting to the destination target fails.
func logdstConnDialError(opts Options, component string, conn net.Conn, target string, err error) {
	logdstConnFailure(opts, component, "dst_conn_dial_error", conn, target, err)
}

// logdstConnNoResponse logs an allowed connection whose destination was reached but ended
// it before sending a byte, which the client sees only as a bare EOF.
func logdstConnNoResponse(opts Options, component string, conn net.Conn, target, host string, err error) {
	logdstConnFailure(opts, component, "dst_conn_no_response", conn, target, err, "host", host)
}

func logdstConnFailure(
	opts Options, component, event string, conn net.Conn, target string, err error, extra ...any,
) {
	if opts.Logger == nil {
		return
	}

	sourceIP, sourcePort := sourceAddr(conn)
	destIP, destPort := parseHostPort(target)
	opts.Logger.Warn(component+"."+event, append([]any{
		"component", component,
		"destination_ip", destIP,
		"destination_port", destPort,
		"dst", net.JoinHostPort(destIP, strconv.Itoa(destPort)),
		"err", err.Error(),
		"source_ip", sourceIP,
		"source_port", sourcePort,
	}, extra...)...)
}
