package filter

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/g0lab/g0efilter/agent/recovery"
	"github.com/g0lab/g0efilter/agent/safeio"
)

// Serve80 starts an HTTP Host-based egress filter.
func Serve80(ctx context.Context, rules *Rules, opts Options) error {
	if opts.ListenAddr == "" {
		opts.ListenAddr = ":65080"
	}

	opts.Denylist = NormalizePatterns(opts.Denylist)
	opts.denyMatcher = newMatcher(opts.Denylist)
	opts.current = currentRules(ctx, rules)

	return serveTCP(ctx, opts.ListenAddr, opts.Logger, handleHTTP, rules, opts, "http")
}

// currentRules reads rules as they stand until ctx, the proxy's own, ends.
func currentRules(ctx context.Context, rules *Rules) func() (*hostMatcher, bool) {
	return func() (*hostMatcher, bool) { return rules.load().allow, ctx.Err() == nil }
}

// handleHTTP processes an individual HTTP connection for Host header filtering.
func handleHTTP(conn net.Conn, allowlist *hostMatcher, opts Options) error {
	var err error
	defer safeio.CloseWithErr(&err, conn)

	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return nil
	}

	// Un-redirected connections to our own listener (e.g. the healthcheck) would
	// loop back through the proxy in audit/learning/default-allow modes.
	orig, origErr := opts.originalDstOf(tc)
	if origErr == nil && orig == conn.LocalAddr().String() {
		if opts.Logger != nil {
			opts.Logger.Debug("http.self_connection_dropped", "src", conn.RemoteAddr().String())
		}

		return nil
	}

	first, br := parseAndValidateHTTP(conn, tc, opts)

	verdict := firstRequestVerdict(first, allowlist, opts)
	if opts.Logger != nil {
		opts.Logger.Debug("http.allowlist_check", "host", first.host, "allowed", verdict == httpForward)
	}

	sourceIP, sourcePort := sourceAddr(conn)

	switch verdict {
	case httpRefuse:
		handleBlockedHTTP(conn, tc, first.host, first.err, sourceIP, sourcePort, opts)

		return nil
	case httpAudit:
		logAuditedHTTP(conn, tc, first.host, first.err, sourceIP, sourcePort, opts)
	case httpForward:
	}

	maybeLearnHostBy(first.host, allowlist, opts)

	return handleAllowedHTTP(conn, tc, first, br, allowlist, opts, verdict == httpForward)
}

// firstRequest is a connection's first request, parsed once: the decision is made
// on its authority and the same parse is what gets forwarded.
type firstRequest struct {
	req  *http.Request // nil when net/http refuses the head
	head []byte        // every byte consumed, for verbatim forwarding or a raw replay
	host string        // the sanitized authority, empty when there is none
	err  error
}

// passedOnRaw reports a head whose stream cannot be framed: one net/http refused, or an
// HTTP/2 preface. Only audit and learning modes, which never block, pass either on.
func passedOnRaw(req *http.Request, opts Options) bool {
	return req == nil || (opts.AuditMode || opts.LearningMode) && req.Method == "PRI" && req.ProtoMajor == 2
}

type httpVerdict int

const (
	httpRefuse httpVerdict = iota // blocked before any dial
	httpAudit                     // would be blocked; audit mode passes it on
	httpForward
)

func firstRequestVerdict(first firstRequest, allowlist *hostMatcher, opts Options) httpVerdict {
	// Nothing can frame or replay an oversized head, whatever the mode.
	if errors.Is(first.err, errHTTPHeadTooLarge) {
		return httpRefuse
	}

	// SECURITY: a server reads the head as net/http does, so one net/http refuses is
	// never authorized; only learning mode, which never blocks, passes one on raw.
	permitted := hostPermittedBy(first.host, allowlist, opts) && (first.err == nil || opts.LearningMode)

	switch {
	case permitted:
		return httpForward
	case audited(permitted, opts):
		return httpAudit
	default:
		return httpRefuse
	}
}

func parseAndValidateHTTP(conn net.Conn, tc *net.TCPConn, opts Options) (firstRequest, *bufio.Reader) {
	_ = conn.SetReadDeadline(time.Now().Add(connectionReadTimeout))
	br := bufio.NewReader(conn)
	req, head, err := readRawHTTPRequestHead(br)
	_ = conn.SetReadDeadline(time.Time{})

	sourceIP, sourcePort := sourceAddr(conn)

	first := firstRequest{req: req, head: head, host: "", err: err}
	if err == nil {
		first.host = validateAndSanitizeHost(requestAuthority(req), sourceIP, sourcePort, opts)
	}

	if opts.Logger != nil && first.host != "" {
		emitHTTPSyntheticEvent(conn, tc, first.host, sourceIP, sourcePort, opts)
	}

	return first, br
}

// requestAuthority is the host a server routes a request by: the request-target's
// for an absolute-form or CONNECT request, which net/http puts in Host, else Host.
func requestAuthority(req *http.Request) string {
	return normalizeHost(req.Host)
}

// originalDstOf is SO_ORIGINAL_DST unless a test replaced it.
func (o Options) originalDstOf(tc *net.TCPConn) (string, error) {
	if o.originalDst != nil {
		return o.originalDst(tc)
	}

	return originalDstTCP(tc)
}

// dialBackend dials the original destination, bypassing the REDIRECT rules.
func (o Options) dialBackend(target string) (net.Conn, error) {
	if o.dial != nil {
		return o.dial(target)
	}

	conn, err := newDialerFromOptions(o).Dial("tcp", target)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", target, err)
	}

	return conn, nil
}

// validateAndSanitizeHost validates the host and returns sanitized version or empty string.
func validateAndSanitizeHost(host, sourceIP string, sourcePort int, opts Options) string {
	sanitized, valid := sanitizeHostWithLogger(host, opts.Logger, "http")
	if valid {
		return sanitized
	}

	if host != "" && opts.Logger != nil {
		opts.Logger.Debug("http.host_invalid",
			"raw_host", host,
			"source_ip", sourceIP,
			"source_port", sourcePort,
		)
	}

	return ""
}

func emitHTTPSyntheticEvent(conn net.Conn, tc *net.TCPConn, host, sourceIP string, sourcePort int, opts Options) {
	target, targetErr := opts.originalDstOf(tc)
	if targetErr == nil {
		_ = EmitSynthetic(opts.Logger, "http", conn, target)
	}

	opts.Logger.Debug("http.host_extracted",
		"host", host,
		"source_ip", sourceIP,
		"source_port", sourcePort,
	)
}

func handleBlockedHTTP(
	conn net.Conn,
	tc *net.TCPConn,
	host string,
	parseErr error,
	sourceIP string,
	sourcePort int,
	opts Options,
) {
	logBlockedHTTP(conn, tc, host, parseErr, sourceIP, sourcePort, opts)

	if opts.DropWithRST {
		_ = tc.SetLinger(0)
	}
}

func logBlockedHTTP(
	conn net.Conn,
	tc *net.TCPConn,
	host string,
	parseErr error,
	sourceIP string,
	sourcePort int,
	opts Options,
) {
	reason := httpViolationReason(host, parseErr, opts)

	// Try to recover original dst so we can compute flow_id and emit synthetic redirect
	destIP, destPort := getDestinationInfo(conn, tc, host, sourceIP, sourcePort, opts)

	// Emitting normalised fields for ingestion; include flow_id when available
	logBlockedConnection(opts, componentHTTP, reason, host, conn, destIP, destPort)
}

// logAuditedHTTP logs a would-be-blocked HTTP request that audit mode lets through.
func logAuditedHTTP(
	conn net.Conn,
	tc *net.TCPConn,
	host string,
	parseErr error,
	sourceIP string,
	sourcePort int,
	opts Options,
) {
	reason := httpViolationReason(host, parseErr, opts)
	destIP, destPort := getDestinationInfo(conn, tc, host, sourceIP, sourcePort, opts)
	logAuditedConnection(opts, componentHTTP, reason, host, conn, destIP, destPort)
}

func httpViolationReason(host string, parseErr error, opts Options) string {
	switch {
	case parseErr != nil:
		return "parse-failed"
	case host == "":
		return "no-host"
	case opts.DefaultAllow:
		return "denylisted"
	default:
		return "not-allowlisted"
	}
}

func getDestinationInfo(
	conn net.Conn,
	tc *net.TCPConn,
	host string,
	sourceIP string,
	sourcePort int,
	opts Options,
) (string, int) {
	tgt, derr := opts.originalDstOf(tc)
	if derr == nil {
		// Only emit synthetic here when host is empty (no-Host case); valid host
		// connections already had EmitSynthetic called in emitHTTPSyntheticEvent.
		if host == "" {
			_ = EmitSynthetic(opts.Logger, "http", conn, tgt)
		}

		destIP, destPort := parseHostPort(tgt)

		return destIP, destPort
	}

	// optional: log original dst recovery failure at debug
	if opts.Logger != nil {
		opts.Logger.Debug("http.orig_dst_unavailable_for_blocked",
			"err", derr.Error(),
			"source_ip", sourceIP,
			"source_port", sourcePort,
		)
	}

	return "", 0
}

// handleAllowedHTTP forwards a permitted connection. logAllowed is false for
// audited flows, which already logged their AUDIT verdict.
func handleAllowedHTTP(
	conn net.Conn, tc *net.TCPConn, first firstRequest, br *bufio.Reader,
	allowlist *hostMatcher, opts Options, logAllowed bool,
) error {
	target, err := opts.originalDstOf(tc)
	if err != nil {
		if opts.Logger != nil {
			opts.Logger.Warn("http.orig_dst_error", "err", err.Error())
		}

		return err
	}

	// No Host header to learn from - record the destination IP instead
	if first.host == "" {
		destIP, _ := parseHostPort(target)
		maybeLearnIP(destIP, opts)
	}

	if opts.Logger != nil && logAllowed {
		logAllowedConnection(opts, componentHTTP, target, first.host, conn)
	}

	return connectAndSpliceHTTP(conn, first, target, br, allowlist, opts)
}

// connectAndSpliceHTTP dials the original destination and forwards the connection.
func connectAndSpliceHTTP(
	conn net.Conn, first firstRequest, target string, br *bufio.Reader, allowlist *hostMatcher, opts Options,
) error {
	backend, err := opts.dialBackend(target)
	if err != nil {
		logdstConnDialError(opts, componentHTTP, conn, target, err)

		return fmt.Errorf("dial backend: %w", err)
	}

	defer func() { _ = backend.Close() }()

	if opts.Logger != nil {
		opts.Logger.Debug("http.splice_start",
			"target", target,
			"host", first.host,
			"buffered_bytes", len(first.head),
		)
	}

	setConnTimeouts(conn, backend, opts)

	// Nothing can frame what follows, so the consumed bytes are replayed and the rest spliced.
	if passedOnRaw(first.req, opts) {
		if len(first.head) > 0 {
			_, writeErr := backend.Write(first.head)
			if writeErr != nil && opts.Logger != nil {
				opts.Logger.Debug("http.backend_head_write_error", "err", writeErr.Error())
			}
		}

		err = bidirectionalCopyWithBufferedReader(conn, backend, br, opts)
		if err != nil {
			logdstConnNoResponse(opts, componentHTTP, conn, target, first.host, err)
		}

		return err
	}

	forwardHTTPRequests(conn, backend, first, br, allowlist, target, opts)

	return nil
}

// forwardHTTPRequests re-authorizes the Host of every request on a persistent
// connection so a keep-alive client cannot switch to an unpermitted authority
// after the first request.
func forwardHTTPRequests(
	conn net.Conn, backend net.Conn, first firstRequest, br *bufio.Reader,
	allowlist *hostMatcher, target string, opts Options,
) {
	start := time.Now()
	done := make(chan struct{})
	upgraded := make(chan bool, 1)
	pending := newPendingResponses()

	go func() {
		defer close(done)
		defer closeWrite(conn)
		defer recovery.Guard(opts.Logger, componentHTTP)

		err := relayResponses(conn, backend, upgraded, pending)
		if err != nil {
			logdstConnNoResponse(opts, componentHTTP, conn, target, first.host, err)
		}
	}()

	defer func() {
		closeWrite(backend)

		<-done
	}()

	if filterRequestStream(conn, backend, first, br, allowlist, target, upgraded, pending, opts) {
		awaitAnswers(backend, pending, done, drainDeadline(opts, start))
	}
}

// filterRequestStream relays each request, applying policy to every authority after
// the first, which handleHTTP decided; it reports whether it stopped on a refusal.
func filterRequestStream(
	conn net.Conn, backend net.Conn, first firstRequest, br *bufio.Reader,
	allowlist *hostMatcher, target string, upgraded <-chan bool, pending *pendingResponses, opts Options,
) bool {
	sourceIP, sourcePort := sourceAddr(conn)
	destIP, destPort := parseHostPort(target)

	req, head := first.req, first.head

	for isFirst := true; ; isFirst = false {
		if !isFirst {
			var err error

			req, head, err = readRawHTTPRequestHead(br)
			if err != nil {
				pending.excuse()

				return false
			}

			host := validateAndSanitizeHost(requestAuthority(req), sourceIP, sourcePort, opts)
			if !authoriseForwardedRequest(conn, host, allowlist, destIP, destPort, opts) {
				pending.excuse()

				return true
			}
		}

		pending.push(req.Method)

		if !forwardRequest(backend, br, req, head, pending) {
			return false
		}

		if !isHTTPUpgrade(req) {
			continue
		}

		if tunnelUpgrade(isFirst, br, upgraded) {
			_, _ = io.Copy(backend, br)
		}

		return false
	}
}

func forwardRequest(
	backend net.Conn, br *bufio.Reader, req *http.Request, head []byte, pending *pendingResponses,
) bool {
	_, err := backend.Write(head)
	if err != nil {
		return false
	}

	err = copyRawHTTPRequestBody(backend, br, req)
	if err != nil {
		// Either side may have cut the body short; the upstream is not blamed on a guess.
		pending.excuse()
	}

	return err == nil
}

func closeWrite(c net.Conn) {
	if hc, ok := c.(interface{ CloseWrite() error }); ok {
		_ = hc.CloseWrite()
	}
}

// tunnelUpgrade reports whether an upgrade request may take the stream off HTTP.
// Splicing an upgrade the backend never accepted would hand the rest of the
// connection through unchecked.
func tunnelUpgrade(wasFirst bool, br *bufio.Reader, upgraded <-chan bool) bool {
	// A genuine upgrade is the first request, with nothing pipelined behind it.
	if !wasFirst || br.Buffered() > 0 {
		return false
	}

	return <-upgraded
}

func readRawHTTPRequestHead(br *bufio.Reader) (*http.Request, []byte, error) {
	head, err := readRawHTTPHeadBytes(br)
	if err != nil {
		return nil, head, err
	}

	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	if err != nil {
		return nil, head, fmt.Errorf("parse HTTP request: %w", err)
	}

	return req, head, nil
}

// maxHTTPHeadBytes bounds a single request or response head. Without it a peer
// that never sends the terminating blank line grows the buffer until the
// connection deadline, which defaults to ten minutes.
const maxHTTPHeadBytes = 64 << 10

// readRawHTTPHeadBytes accumulates the head verbatim. ReadSlice rather than
// ReadString so a single endless header line is bounded too.
func readRawHTTPHeadBytes(br *bufio.Reader) ([]byte, error) {
	var head bytes.Buffer

	for {
		chunk, err := br.ReadSlice('\n')

		if head.Len()+len(chunk) > maxHTTPHeadBytes {
			return head.Bytes(), errHTTPHeadTooLarge
		}

		head.Write(chunk)

		// A partial line: the head is longer than bufio's buffer, not malformed.
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}

		if err != nil {
			return head.Bytes(), fmt.Errorf("read HTTP request head: %w", err)
		}

		if string(chunk) == "\r\n" || string(chunk) == "\n" {
			return head.Bytes(), nil
		}
	}
}

func copyRawHTTPRequestBody(dst io.Writer, src *bufio.Reader, req *http.Request) error {
	if slices.Contains(req.TransferEncoding, "chunked") {
		return copyRawChunkedBody(dst, src)
	}

	if req.ContentLength <= 0 {
		return nil
	}

	_, err := io.CopyN(dst, src, req.ContentLength)
	if err != nil {
		return fmt.Errorf("copy HTTP request body: %w", err)
	}

	return nil
}

// maxChunkLineBytes is net/http's own limit on a chunk-size line, so every line a
// net/http server would frame fits. maxTrailerBytes bounds trailers as a head is.
const (
	maxChunkLineBytes = 4096
	maxTrailerBytes   = maxHTTPHeadBytes
)

func copyRawChunkedBody(dst io.Writer, src *bufio.Reader) error {
	return walkChunkedBody(dst, src, func(size int64) error {
		_, err := io.CopyN(dst, src, size)
		if err != nil {
			return fmt.Errorf("copy HTTP chunk: %w", err)
		}

		return nil
	})
}

// walkChunkedBody copies a chunked body's framing lines to dst and hands each chunk's
// data to data, which the response relay moves off the bare conn.
func walkChunkedBody(dst io.Writer, src *bufio.Reader, data func(size int64) error) error {
	for {
		line, err := copyRawLine(dst, src, maxChunkLineBytes)
		if err != nil {
			return err
		}

		size, err := parseChunkSize(line)
		if err != nil {
			return err
		}

		if size == 0 {
			return copyRawTrailers(dst, src)
		}

		err = data(size)
		if err != nil {
			return err
		}

		line, err = copyRawLine(dst, src, maxChunkLineBytes)
		if err != nil {
			return err
		}

		if line != "\r\n" && line != "\n" {
			return errInvalidChunkTerminator
		}
	}
}

var (
	errInvalidChunkSize       = errors.New("invalid HTTP chunk size")
	errInvalidChunkTerminator = errors.New("invalid HTTP chunk terminator")
	errHTTPHeadTooLarge       = errors.New("HTTP head exceeds the maximum size")
	errHTTPLineTooLong        = errors.New("HTTP chunk line or trailers exceed the maximum size")
)

func parseChunkSize(line string) (int64, error) {
	sizeText, _, _ := strings.Cut(strings.TrimSpace(line), ";")

	size, err := strconv.ParseInt(sizeText, 16, 64)
	if err != nil {
		return 0, fmt.Errorf("parse HTTP chunk size: %w", err)
	}

	if size < 0 {
		return 0, errInvalidChunkSize
	}

	return size, nil
}

func copyRawTrailers(dst io.Writer, src *bufio.Reader) error {
	budget := maxTrailerBytes

	for {
		line, err := copyRawLine(dst, src, budget)
		if err != nil {
			return err
		}

		budget -= len(line)

		if line == "\r\n" || line == "\n" {
			return nil
		}
	}
}

// copyRawLine forwards one line verbatim. A line longer than limit is refused
// before any of it is written; ReadSlice keeps an endless line bounded.
func copyRawLine(dst io.Writer, src *bufio.Reader, limit int) (string, error) {
	var line []byte

	for {
		chunk, err := src.ReadSlice('\n')
		if len(line)+len(chunk) > limit {
			return "", errHTTPLineTooLong
		}

		line = append(line, chunk...)

		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}

		if len(line) > 0 {
			_, writeErr := dst.Write(line)
			if writeErr != nil {
				return string(line), fmt.Errorf("write raw HTTP line: %w", writeErr)
			}
		}

		if err != nil {
			return string(line), fmt.Errorf("read raw HTTP line: %w", err)
		}

		return string(line), nil
	}
}

// authoriseForwardedRequest applies policy to a later request on a persistent
// connection. It returns false when forwarding must stop (blocked, not audit).
func authoriseForwardedRequest(
	conn net.Conn, host string, allowlist *hostMatcher, destIP string, destPort int, opts Options,
) bool {
	// SECURITY: a rule or grant withdrawn since the connection opened admits no
	// further request on it, or keep-alive would outlast a revocation.
	if opts.current != nil {
		var serving bool

		allowlist, serving = opts.current()
		if !serving {
			if opts.Logger != nil {
				opts.Logger.Debug("http.policy_replaced", "host", host, "src", conn.RemoteAddr().String())
			}

			return false
		}
	}

	permitted := hostPermittedBy(host, allowlist, opts)
	reason := httpViolationReason(host, nil, opts)

	switch {
	case permitted:
		if opts.Logger != nil {
			logAllowedConnection(opts, componentHTTP, net.JoinHostPort(destIP, strconv.Itoa(destPort)), host, conn)
		}

		maybeLearnHostBy(host, allowlist, opts)
	case audited(permitted, opts):
		logAuditedConnection(opts, componentHTTP, reason, host, conn, destIP, destPort)
	default:
		logBlockedConnection(opts, componentHTTP, reason, host, conn, destIP, destPort)

		return false
	}

	return true
}

// isHTTPUpgrade reports whether a request switches the connection off HTTP/1.1
// (CONNECT tunnels or Connection: Upgrade, e.g. WebSocket).
func isHTTPUpgrade(req *http.Request) bool {
	if req.Method == http.MethodConnect {
		return true
	}

	for v := range strings.SplitSeq(req.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(v), "upgrade") {
			return true
		}
	}

	return false
}

// normalizeHost strips any port, lowercases, and trims a trailing dot so the
// value can be matched against the allowlist.
func normalizeHost(host string) string {
	if host == "" {
		return ""
	}

	h, _, err := net.SplitHostPort(host)
	if err == nil {
		host = h
	}

	return strings.TrimSuffix(strings.ToLower(host), ".")
}
