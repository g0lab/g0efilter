package filter

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/g0lab/g0efilter/agent/netutil"
)

const (
	// A random port can collide with a forward in flight; a fresh pick nearly
	// always succeeds, and the bound keeps a full range from spinning.
	dnsForwardBindAttempts = 8
	// Each upstream gets a query and one retry on a fresh port.
	dnsUDPAttempts = 2
	// More address and CNAME answers than any real reply carries: a reply past it is
	// refused whole, so dns-strict never opens part of an answer.
	dnsMaxAnswerRecords = 1024
)

var (
	errReplyMismatch     = errors.New("dns reply does not answer the query")
	errUpstreamFailed    = errors.New("dns upstream answered an error without the question")
	errDNSTooManyRecords = errors.New("dns reply carries more answers than the proxy collects")
)

// dnsReply is an upstream reply, checked against the query it answers.
type dnsReply struct {
	msg        []byte // the reply up to the end of its last record
	opt        []byte // its OPT record re-encoded, for a truncated relay
	records    []answerRecord
	length     int // the uncompressed length miekg/dns's Msg.Len reported
	txtLen     int // answer TXT text in miekg/dns's escaped form
	rcode      int // extended by the OPT record, as miekg/dns reported it
	flags      uint16
	truncated  bool
	nullRecord bool
}

// answerRecord is an A, AAAA or CNAME answer, kept for the IP allowlist to rebuild from.
type answerRecord struct {
	ip net.IP // nil for a CNAME
	rr dnsRR
}

const (
	sectionAnswer = iota
	sectionAuthority
	sectionAdditional
)

// SECURITY: parseReply takes msg only as q's answer under id. An off-path attacker
// who guesses the port and ID must still echo q's name, type and class. A reply
// with no question is never relayed: as FORMERR, SERVFAIL, NOTIMP or REFUSED with no
// answers it fails the attempt, and anything else is not a reply to q. Names in
// record data are read from the message cut at the record's end, as miekg/dns did,
// so none can run on into the next record. Over UDP a truncated reply is not read
// past its question.
func parseReply(msg []byte, id uint16, q *dnsQuery, udp, oversized bool) (*dnsReply, error) {
	if len(msg) < dnsHeaderLen {
		return nil, errDNSShort
	}

	flags := be16(msg, 2)
	if be16(msg, 0) != id || flags&flagQR == 0 || int(flags&opcodeMask)>>11 != q.opcode() {
		return nil, errReplyMismatch
	}

	reply := &dnsReply{flags: flags, rcode: int(flags & rcodeMask), length: dnsHeaderLen}

	off, err := reply.readQuestion(msg, q)
	if err != nil {
		return nil, err
	}

	if udp && (flags&flagTC != 0 || oversized) {
		reply.truncated = true

		return reply, nil
	}

	off, err = reply.readSections(msg, off)
	if err != nil {
		return nil, err
	}

	reply.msg = msg[:off]

	return reply, nil
}

func (r *dnsReply) readSections(msg []byte, off int) (int, error) {
	counts := [3]int{int(be16(msg, 6)), int(be16(msg, 8)), int(be16(msg, 10))}

	for section, count := range counts {
		for range count {
			var err error

			off, err = r.readRecord(msg, off, section)
			if err != nil {
				return 0, err
			}
		}
	}

	return off, nil
}

// readQuestion checks the reply echoes q's question.
func (r *dnsReply) readQuestion(msg []byte, q *dnsQuery) (int, error) {
	switch be16(msg, 4) {
	case 0:
		switch r.rcode {
		case rcodeFormatError, rcodeServerFailure, rcodeNotImplemented, rcodeRefused:
			if be16(msg, 6) == 0 {
				return 0, errUpstreamFailed
			}
		}

		return 0, errReplyMismatch
	case 1:
		return r.matchQuestion(msg, q)
	default:
		return 0, errReplyMismatch
	}
}

func (r *dnsReply) matchQuestion(msg []byte, q *dnsQuery) (int, error) {
	wire, off, err := readNameWire(msg, dnsHeaderLen)
	if err != nil {
		return 0, err
	}

	if off+4 > len(msg) {
		return 0, errDNSShort
	}

	if !equalFoldName(wire, q.question.wire) || be16(msg, off) != q.question.qtype ||
		be16(msg, off+2) != q.question.class {
		return 0, errReplyMismatch
	}

	r.length += len(wire) + 4

	return off + 4, nil
}

// recordHead is a record's fixed fields; its owner name is decoded only if kept.
type recordHead struct {
	owner int // the owner name's offset
	ttl   uint32
	rtype uint16
	class uint16
}

// readRecord reads one record and returns the offset after it. Lengths follow
// miekg/dns's Msg.Len, which the response size limit was tuned against.
func (r *dnsReply) readRecord(msg []byte, off, section int) (int, error) {
	ownerLen, next, err := skipName(msg, off)
	if err != nil {
		return 0, err
	}

	if next+10 > len(msg) {
		return 0, errDNSShort
	}

	head := recordHead{
		owner: off, ttl: binary.BigEndian.Uint32(msg[next+4:]), rtype: be16(msg, next), class: be16(msg, next+2),
	}
	start := next + 10

	end := start + int(be16(msg, next+8))
	if end > len(msg) {
		return 0, errDNSRdata
	}

	r.length += ownerLen + 10

	if section == sectionAnswer && head.rtype == typeNULL {
		r.nullRecord = true
	}

	err = r.readRdata(msg[:end], start, section, head)
	if err != nil {
		return 0, err
	}

	return end, nil
}

// readRdata decodes the record data in msg[start:], msg ending where the record does.
func (r *dnsReply) readRdata(msg []byte, start, section int, head recordHead) error {
	rdata := msg[start:]

	if len(rdata) == 0 {
		r.length += emptyRdataLen(head.rtype)

		return nil
	}

	switch head.rtype {
	case typeA, typeAAAA:
		return r.readAddress(msg, rdata, section, head)
	case typeCNAME, typeNS, typePTR:
		return r.readNameRdata(msg, start, section, head)
	case typeMX:
		return r.readNames(msg, start+2, 2, 1)
	case typeSRV:
		return r.readNames(msg, start+6, 6, 1)
	case typeSOA:
		return r.readNames(msg, start, 20, 2)
	case typeTXT:
		return r.readTXT(rdata, section)
	case typeOPT:
		return r.readOPT(rdata, section, head)
	default:
		r.length += len(rdata)

		return nil
	}
}

// emptyRdataLen is what miekg/dns's Len counted for a record with no data: one
// octet for each empty name and the type's fixed fields.
func emptyRdataLen(rtype uint16) int {
	switch rtype {
	case typeCNAME, typeNS, typePTR:
		return 1
	case typeMX:
		return 3
	case typeSRV:
		return 7
	case typeSOA:
		return 22
	default:
		return 0
	}
}

func (r *dnsReply) readAddress(msg, rdata []byte, section int, head recordHead) error {
	size := net.IPv4len
	if head.rtype == typeAAAA {
		size = net.IPv6len
	}

	if len(rdata) != size {
		return errDNSRdata
	}

	r.length += size

	if section != sectionAnswer {
		return nil
	}

	return r.keep(msg, head, rdata, net.IP(rdata))
}

func (r *dnsReply) readNameRdata(msg []byte, start, section int, head recordHead) error {
	if section == sectionAnswer && head.rtype == typeCNAME {
		target, next, err := readNameWire(msg, start)
		if err != nil {
			return err
		}

		if next != len(msg) {
			return errDNSRdata
		}

		r.length += len(target)

		return r.keep(msg, head, target, nil)
	}

	size, next, err := skipName(msg, start)
	if err != nil {
		return err
	}

	if next != len(msg) {
		return errDNSRdata
	}

	r.length += size

	return nil
}

// keep collects an answer the IP allowlist and dns-strict read.
func (r *dnsReply) keep(msg []byte, head recordHead, rdata []byte, ip net.IP) error {
	if len(r.records) >= dnsMaxAnswerRecords {
		return errDNSTooManyRecords
	}

	owner, _, err := readNameWire(msg, head.owner)
	if err != nil {
		return err
	}

	r.records = append(r.records, answerRecord{
		ip: ip,
		rr: dnsRR{name: owner, rdata: rdata, ttl: head.ttl, rtype: head.rtype, class: head.class},
	})

	return nil
}

// readNames reads count names from off, then expects fixed more octets to end the
// record; fixed counts octets before the names too (MX, SRV) or after them (SOA).
func (r *dnsReply) readNames(msg []byte, off, fixed, count int) error {
	if off > len(msg) {
		return errDNSRdata
	}

	r.length += fixed

	for range count {
		size, next, err := skipName(msg, off)
		if err != nil {
			return err
		}

		r.length += size
		off = next
	}

	trailer := 0
	if count == 2 {
		trailer = fixed
	}

	if off+trailer != len(msg) {
		return errDNSRdata
	}

	return nil
}

func (r *dnsReply) readTXT(rdata []byte, section int) error {
	for off := 0; off < len(rdata); {
		size := int(rdata[off])
		off++

		if off+size > len(rdata) {
			return errDNSRdata
		}

		escaped := txtPresentedLen(rdata[off : off+size])
		r.length += 1 + escaped

		if section == sectionAnswer {
			r.txtLen += escaped
		}

		off += size
	}

	return nil
}

// txtPresentedLen is the length miekg/dns's escaped TXT string had: quotes and
// backslashes doubled, unprintable bytes as \DDD.
func txtPresentedLen(text []byte) int {
	n := 0

	for _, c := range text {
		switch {
		case c == '"' || c == '\\':
			n += 2
		case c < ' ' || c > '~':
			n += 4
		default:
			n++
		}
	}

	return n
}

// readOPT keeps, for a truncated relay, an OPT record with only the extended rcode
// and DO bit: the upstream's options never reach a client that could not take them.
func (r *dnsReply) readOPT(rdata []byte, section int, head recordHead) error {
	err := checkOptions(rdata)
	if err != nil {
		return err
	}

	r.length += len(rdata)

	if section == sectionAdditional {
		r.opt = appendOPT(nil, dnsForwardUDPSize, head.ttl&(0xFF<<24|ednsDO))
		r.rcode = int(r.flags&rcodeMask) | int(head.ttl>>24)<<4
	}

	return nil
}

// equalFoldName compares wire-form names as DNS does, ignoring ASCII case.
func equalFoldName(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}

	return true
}

func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}

	return c
}

func randomDNSID() uint16 {
	var b [2]byte

	_, _ = rand.Read(b[:]) // never fails: crypto/rand crashes the program instead

	return binary.BigEndian.Uint16(b[:])
}

// forward sends source's query to its upstreams in turn, over UDP first and over TCP
// when truncated, within the handler's timeout; it fails with the last upstream's error.
func (handler *dnsHandler) forward(q *dnsQuery, source string) (*dnsReply, error) {
	ctx, cancel := context.WithTimeout(context.Background(), handler.timeout)
	defer cancel()

	upstreams := handler.upstreamsFor(q, source)
	lastErr := os.ErrDeadlineExceeded

	for i, up := range upstreams {
		for attempt := range dnsUDPAttempts {
			left := (len(upstreams)-i)*dnsUDPAttempts - attempt

			reply, err := handler.exchangeUDP(ctx, shareDeadline(ctx, 1, left), q, up)
			if err != nil {
				lastErr = fmt.Errorf("upstream %s: %w", up, err)

				continue
			}

			if !reply.truncated {
				return reply, nil
			}

			if handler.opts.Logger != nil {
				handler.opts.Logger.Debug("dns.upstream_truncated", "upstream", up, "retrying_tcp", true)
			}

			// TCP takes the shares of this upstream's unused UDP attempts, so a stalled
			// one leaves the later upstreams theirs.
			reply, err = handler.exchangeTCP(ctx, shareDeadline(ctx, dnsUDPAttempts-attempt, left), q, up)
			if err == nil {
				return reply, nil
			}

			lastErr = fmt.Errorf("upstream %s over tcp: %w", up, err)

			break
		}
	}

	return nil, lastErr
}

// shareDeadline gives shares of the attempts left their part of the time remaining,
// so a silent upstream cannot spend the retry's and the other upstreams' share.
func shareDeadline(ctx context.Context, shares, attemptsLeft int) time.Time {
	deadline, _ := ctx.Deadline()

	return time.Now().Add(time.Until(deadline) * time.Duration(shares) / time.Duration(max(attemptsLeft, 1)))
}

// SECURITY: exchangeUDP gives every query a fresh random ID and its own socket on a
// random port in the pinned range, connected to the upstream so the kernel drops
// datagrams from anywhere else. A datagram failing the checks is ignored, not fatal,
// so a spoofed one cannot make the real answer go unread; the deadline bounds the wait.
func (handler *dnsHandler) exchangeUDP(
	ctx context.Context, deadline time.Time, q *dnsQuery, upstream string,
) (*dnsReply, error) {
	conn, err := dialForward(ctx, upstream, handler.timeout)
	if err != nil {
		return nil, err
	}

	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(deadline)

	id := randomDNSID()

	_, err = conn.Write(q.upstreamPacket(id))
	if err != nil {
		return nil, fmt.Errorf("send query: %w", err)
	}

	// One octet more than the query invited shows a reply too big for it.
	limit := q.upstreamLimit()
	buf := make([]byte, limit+1)

	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, fmt.Errorf("read reply: %w", err)
		}

		reply, err := parseReply(buf[:n], id, q, true, n > limit)
		if err == nil || errors.Is(err, errUpstreamFailed) {
			return reply, err
		}
	}
}

func dialForward(ctx context.Context, upstream string, timeout time.Duration) (net.Conn, error) {
	var err error

	for range dnsForwardBindAttempts {
		var conn net.Conn

		conn, err = netutil.MarkedDNSDialer(timeout).DialContext(ctx, "udp", upstream)
		if err == nil {
			return conn, nil
		}

		if !errors.Is(err, syscall.EADDRINUSE) {
			break
		}
	}

	return nil, fmt.Errorf("dial upstream: %w", err)
}

// exchangeTCP asks one upstream over TCP; a reply that fails the checks is an error.
func (handler *dnsHandler) exchangeTCP(
	ctx context.Context, deadline time.Time, q *dnsQuery, upstream string,
) (*dnsReply, error) {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	conn, err := handler.markedDialer().DialContext(ctx, "tcp", upstream)
	if err != nil {
		return nil, fmt.Errorf("dial upstream: %w", err)
	}

	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(deadline)

	id := randomDNSID()

	frame, err := frameTCP(q.upstreamPacket(id))
	if err != nil {
		return nil, err
	}

	_, err = conn.Write(frame)
	if err != nil {
		return nil, fmt.Errorf("send query: %w", err)
	}

	msg, err := readFramed(conn)
	if err != nil {
		return nil, err
	}

	return parseReply(msg, id, q, false, false)
}

// readFramed reads one length-prefixed DNS message; the prefix caps it at 65535 octets.
func readFramed(conn io.Reader) ([]byte, error) {
	var prefix [2]byte

	_, err := io.ReadFull(conn, prefix[:])
	if err != nil {
		return nil, fmt.Errorf("read length: %w", err)
	}

	msg := make([]byte, binary.BigEndian.Uint16(prefix[:]))

	_, err = io.ReadFull(conn, msg)
	if err != nil {
		return nil, fmt.Errorf("read message: %w", err)
	}

	return msg, nil
}
