package filter

import (
	"encoding/binary"
	"errors"
	"strings"
)

const (
	dnsHeaderLen     = 12
	dnsMinUDPSize    = 512
	dnsMaxMsgSize    = 65535
	dnsMaxNameOctets = 255
	// miekg/dns's limit, (255+1)/2-2: a name needing more pointers than that loops.
	dnsMaxPointers = (dnsMaxNameOctets+1)/2 - 2

	opcodeQuery = 0

	flagQR     = 1 << 15
	flagAA     = 1 << 10
	flagTC     = 1 << 9
	flagRD     = 1 << 8
	flagZ      = 1 << 6
	flagCD     = 1 << 4
	opcodeMask = 0xF << 11
	rcodeMask  = 0xF

	typeA     = 1
	typeNS    = 2
	typeCNAME = 5
	typeSOA   = 6
	typeNULL  = 10
	typePTR   = 12
	typeMX    = 15
	typeTXT   = 16
	typeAAAA  = 28
	typeSRV   = 33
	typeOPT   = 41

	classINET = 1

	// The EDNS0 payload size forwarded at most: DNS Flag Day 2020's, which keeps a
	// reply in one unfragmented datagram on the upstream path.
	dnsForwardUDPSize = 1232
	// A forwarded query is header, one name and an OPT record, so it always fits
	// a plain UDP datagram; anything bigger is refused rather than framed.
	dnsMaxForwardQuery = dnsMinUDPSize
	ednsDO             = 1 << 15
	// optRecordLen is a bare OPT record: root owner, type, class, TTL, no data.
	optRecordLen = 11

	rcodeSuccess        = 0
	rcodeFormatError    = 1
	rcodeServerFailure  = 2
	rcodeNameError      = 3
	rcodeNotImplemented = 4
	rcodeRefused        = 5
)

var (
	errDNSShort     = errors.New("dns message truncated")
	errDNSLongName  = errors.New("dns name longer than 255 octets")
	errDNSPointers  = errors.New("dns name follows too many compression pointers")
	errDNSLabelType = errors.New("dns name uses a reserved label type")
	errDNSRdata     = errors.New("dns record data overruns the message")
	errDNSOption    = errors.New("dns EDNS0 option overruns its record")
	errDNSTooLong   = errors.New("dns message longer than 65535 octets")
	errDNSTwoOPT    = errors.New("dns query carries more than one OPT record")
)

// queryAction is what the server does with a packet before any policy applies.
type queryAction int

const (
	queryAccept queryAction = iota
	// queryIgnore sends nothing: a reply to junk could amplify an attack.
	queryIgnore
	queryFormErr
	queryNotImp
)

// dnsQuery is a parsed client query: the parts the filter decides on and forwards.
type dnsQuery struct {
	question *dnsQuestion // nil for a query that ends after its header
	opt      *ednsOPT
	id       uint16
	flags    uint16 // header bits as received; QR is always clear
}

type dnsQuestion struct {
	name  string // presentation form, escaped as miekg/dns did, ending in "."
	wire  []byte // the name uncompressed, as it is forwarded and echoed
	qtype uint16
	class uint16
}

// ednsOPT is what the proxy keeps of the client's OPT record.
type ednsOPT struct {
	class uint16 // the requester's UDP payload size
	do    bool   // DNSSEC OK
}

// dnsRR is a record the proxy writes itself, every name uncompressed.
type dnsRR struct {
	name  []byte
	rdata []byte
	ttl   uint32
	rtype uint16
	class uint16
}

// dnsResponse is one reply to a client: built by the proxy, or an upstream
// message relayed whole.
type dnsResponse struct {
	question *dnsQuestion
	answers  []dnsRR
	relayed  []byte // the upstream message, its ID already the client's
	opt      []byte // a bare OPT record for a truncated relayed message, its extended rcode kept
	id       uint16
	flags    uint16
}

func be16(msg []byte, off int) uint16 {
	return binary.BigEndian.Uint16(msg[off:])
}

// parseQuery reads a client query as miekg/dns's server did, so every query keeps
// the answer it had: the header checks first, then a lenient walk of the sections.
func parseQuery(msg []byte) (*dnsQuery, queryAction) {
	query, action := checkQueryHeader(msg)
	if action != queryAccept || len(msg) == dnsHeaderLen {
		return query, action
	}

	question, off, err := parseQuestion(msg, dnsHeaderLen)
	if err != nil {
		return query, queryFormErr
	}

	query.question = question

	off, err = skipQueryRecords(msg, off, int(be16(msg, 6))+int(be16(msg, 8)))
	if err != nil {
		return query, queryFormErr
	}

	query.opt, err = parseQueryAdditional(msg, off, int(be16(msg, 10)))
	if err != nil || query.forwardSize() > dnsMaxForwardQuery {
		return query, queryFormErr
	}

	return query, queryAccept
}

// checkQueryHeader applies miekg/dns's DefaultMsgAcceptFunc, but answers NOTIFY
// NOTIMP too: a recursive proxy has no zone to be told about.
func checkQueryHeader(msg []byte) (*dnsQuery, queryAction) {
	if len(msg) < dnsHeaderLen {
		return nil, queryIgnore
	}

	query := &dnsQuery{question: nil, opt: nil, id: be16(msg, 0), flags: be16(msg, 2)}
	if query.flags&flagQR != 0 {
		return nil, queryIgnore
	}

	if query.opcode() != opcodeQuery {
		return query, queryNotImp
	}

	if be16(msg, 4) != 1 || be16(msg, 6) > 1 || be16(msg, 8) > 1 || be16(msg, 10) > 2 {
		return query, queryFormErr
	}

	return query, queryAccept
}

// parseQuestion keeps miekg/dns's leniency: a question that ends after its name
// has type and class 0, and one that ends after its type has class 0.
func parseQuestion(msg []byte, off int) (*dnsQuestion, int, error) {
	wire, name, off, err := readName(msg, off)
	if err != nil {
		return nil, 0, err
	}

	question := &dnsQuestion{name: name, wire: wire, qtype: 0, class: 0}
	if off == len(msg) {
		return question, off, nil
	}

	if off+2 > len(msg) {
		return nil, 0, errDNSShort
	}

	question.qtype = be16(msg, off)
	off += 2

	if off == len(msg) {
		return question, off, nil
	}

	if off+2 > len(msg) {
		return nil, 0, errDNSShort
	}

	question.class = be16(msg, off)

	return question, off + 2, nil
}

// skipQueryRecords walks records the proxy never forwards. A message that ends
// early ends every section, as miekg/dns read a count larger than the data.
func skipQueryRecords(msg []byte, off, count int) (int, error) {
	for range count {
		if off == len(msg) {
			return off, nil
		}

		_, next, err := readQueryRecord(msg, off)
		if err != nil {
			return 0, err
		}

		off = next
	}

	return off, nil
}

// parseQueryAdditional returns the query's OPT record. miekg/dns kept the last of
// several; RFC 6891 section 6.1.1 answers that query FORMERR.
func parseQueryAdditional(msg []byte, off, count int) (*ednsOPT, error) {
	var opt *ednsOPT

	for range count {
		if off == len(msg) {
			break
		}

		record, next, err := readQueryRecord(msg, off)
		if err != nil {
			return nil, err
		}

		if record.rtype == typeOPT {
			if opt != nil {
				return nil, errDNSTwoOPT
			}

			err = checkOptions(record.rdata)
			if err != nil {
				return nil, err
			}

			opt = &ednsOPT{class: record.class, do: record.ttl&ednsDO != 0}
		}

		off = next
	}

	return opt, nil
}

// readQueryRecord reads one record's fixed fields and bounds its data.
func readQueryRecord(msg []byte, off int) (dnsRR, int, error) {
	_, off, err := skipName(msg, off)
	if err != nil {
		return dnsRR{}, 0, err
	}

	if off+10 > len(msg) {
		return dnsRR{}, 0, errDNSShort
	}

	record := dnsRR{
		name:  nil,
		rtype: be16(msg, off),
		class: be16(msg, off+2),
		ttl:   binary.BigEndian.Uint32(msg[off+4:]),
		rdata: nil,
	}

	end := off + 10 + int(be16(msg, off+8))
	if end > len(msg) {
		return dnsRR{}, 0, errDNSRdata
	}

	record.rdata = msg[off+10 : end]

	return record, end, nil
}

func checkOptions(rdata []byte) error {
	for off := 0; off < len(rdata); {
		if off+4 > len(rdata) {
			return errDNSOption
		}

		off += 4 + int(be16(rdata, off+2))
		if off > len(rdata) {
			return errDNSOption
		}
	}

	return nil
}

// readName decodes a name with miekg/dns's limits, returning its wire form
// uncompressed, its escaped presentation form and the offset after it.
func readName(msg []byte, off int) ([]byte, string, int, error) {
	name := nameReader{next: -1, budget: dnsMaxNameOctets, keepWire: true, keepText: true}

	return name.read(msg, off)
}

// readNameWire is readName without the presentation form.
func readNameWire(msg []byte, off int) ([]byte, int, error) {
	name := nameReader{next: -1, budget: dnsMaxNameOctets, keepWire: true}
	wire, _, next, err := name.read(msg, off)

	return wire, next, err
}

// skipName checks a name and returns its uncompressed length and the offset after
// it, allocating nothing: most names in a reply are only measured.
func skipName(msg []byte, off int) (int, int, error) {
	name := nameReader{next: -1, budget: dnsMaxNameOctets}
	_, _, next, err := name.read(msg, off)

	return name.size, next, err
}

// nameReader walks a name, keeping the forms its caller asked for.
type nameReader struct {
	wire     []byte
	present  strings.Builder
	next     int // the offset after the first pointer, -1 until one is followed
	budget   int // octets the name has left of 255
	size     int // the name's uncompressed length so far
	pointers int
	keepWire bool
	keepText bool
}

func (n *nameReader) read(msg []byte, off int) ([]byte, string, int, error) {
	for {
		if off >= len(msg) {
			return nil, "", 0, errDNSShort
		}

		c := int(msg[off])
		off++

		var err error

		switch c & 0xC0 {
		case 0x00:
			if c == 0 {
				return n.done(off)
			}

			err = n.label(msg, off, c)
			off += c
		case 0xC0:
			off, err = n.pointer(msg, off, c)
		default:
			err = errDNSLabelType
		}

		if err != nil {
			return nil, "", 0, err
		}
	}
}

// label takes the c octets at msg[off:].
func (n *nameReader) label(msg []byte, off, c int) error {
	if off+c > len(msg) {
		return errDNSShort
	}

	n.budget -= c + 1
	if n.budget <= 0 {
		return errDNSLongName
	}

	n.size += c + 1
	label := msg[off : off+c]

	if n.keepWire {
		n.wire = append(append(n.wire, msg[off-1]), label...)
	}

	if n.keepText {
		writePresentedLabel(&n.present, label)
		n.present.WriteByte('.')
	}

	return nil
}

// pointer follows the compression pointer whose first octet c preceded off.
func (n *nameReader) pointer(msg []byte, off, c int) (int, error) {
	if off >= len(msg) {
		return 0, errDNSShort
	}

	n.pointers++
	if n.pointers == 1 {
		n.next = off + 1
	} else if n.pointers > dnsMaxPointers {
		return 0, errDNSPointers
	}

	return (c&0x3F)<<8 | int(msg[off]), nil
}

// done ends the name at the octet before off, its terminating zero.
func (n *nameReader) done(off int) ([]byte, string, int, error) {
	if n.next < 0 {
		n.next = off
	}

	n.size++

	if n.keepWire {
		n.wire = append(n.wire, 0)
	}

	if !n.keepText {
		return n.wire, "", n.next, nil
	}

	if n.present.Len() == 0 {
		return n.wire, ".", n.next, nil
	}

	return n.wire, n.present.String(), n.next, nil
}

// writePresentedLabel escapes a label as miekg/dns did, so a hostile name reaches
// the logs printable and the sanitizer rejects it.
func writePresentedLabel(b *strings.Builder, label []byte) {
	for _, c := range label {
		switch {
		case strings.IndexByte(`. '@;()"\`, c) >= 0:
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < ' ' || c > '~':
			b.WriteByte('\\')
			b.WriteByte('0' + c/100)
			b.WriteByte('0' + c/10%10)
			b.WriteByte('0' + c%10)
		default:
			b.WriteByte(c)
		}
	}
}

// nameWire encodes a sanitized name, or "" for the root.
func nameWire(name string) []byte {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return []byte{0}
	}

	wire := make([]byte, 0, len(name)+2)

	for label := range strings.SplitSeq(name, ".") {
		wire = append(append(wire, byte(len(label))), label...) //nolint:gosec // sanitized labels are at most 63 octets
	}

	return append(wire, 0)
}

func (q *dnsQuery) opcode() int {
	return int(q.flags&opcodeMask) >> 11
}

// udpLimit is the largest reply the client takes over UDP (RFC 6891 section 6.2.5).
func (q *dnsQuery) udpLimit() int {
	if q.opt != nil && q.opt.class > dnsMinUDPSize {
		return int(q.opt.class)
	}

	return dnsMinUDPSize
}

// upstreamLimit is the largest UDP reply the forwarded query invites.
func (q *dnsQuery) upstreamLimit() int {
	if q.opt == nil {
		return dnsMinUDPSize
	}

	return max(dnsMinUDPSize, int(q.forwardPayload()))
}

func (q *dnsQuery) forwardPayload() uint16 {
	return min(q.opt.class, dnsForwardUDPSize)
}

// forwardSize is the length upstreamPacket produces.
func (q *dnsQuery) forwardSize() int {
	if q.question == nil {
		return dnsHeaderLen
	}

	size := dnsHeaderLen + len(q.question.wire) + 4
	if q.opt != nil {
		size += optRecordLen
	}

	return size
}

// SECURITY: upstreamPacket re-encodes the query under a fresh ID from what the
// policy parsed: the question, and for an EDNS0 client an OPT record rebuilt with
// version 0, the DO bit, the client's payload size capped at 1232 and no options.
// Option data the client chose never reaches the upstream, and the upstream is
// never invited to send a reply big enough to fragment on its way back.
func (q *dnsQuery) upstreamPacket(id uint16) []byte {
	msg := make([]byte, dnsHeaderLen, q.forwardSize())
	binary.BigEndian.PutUint16(msg[0:], id)
	binary.BigEndian.PutUint16(msg[2:], q.flags)
	binary.BigEndian.PutUint16(msg[4:], 1)

	msg = appendQuestion(msg, q.question)

	if q.opt != nil {
		binary.BigEndian.PutUint16(msg[10:], 1)

		var ttl uint32
		if q.opt.do {
			ttl = ednsDO
		}

		msg = appendOPT(msg, q.forwardPayload(), ttl)
	}

	return msg
}

// appendOPT appends a bare OPT record with no options.
func appendOPT(msg []byte, class uint16, ttl uint32) []byte {
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, typeOPT)
	msg = binary.BigEndian.AppendUint16(msg, class)
	msg = binary.BigEndian.AppendUint32(msg, ttl)

	return binary.BigEndian.AppendUint16(msg, 0)
}

func appendQuestion(msg []byte, question *dnsQuestion) []byte {
	msg = append(msg, question.wire...)
	msg = binary.BigEndian.AppendUint16(msg, question.qtype)

	return binary.BigEndian.AppendUint16(msg, question.class)
}

// reply starts a response as miekg/dns's SetReply did: the ID, opcode, question
// and, for a standard query, the RD and CD bits.
func (q *dnsQuery) reply(rcode int) *dnsResponse {
	flags := uint16(flagQR) | q.flags&opcodeMask | uint16(rcode&rcodeMask)
	if q.opcode() == opcodeQuery {
		flags |= q.flags & (flagRD | flagCD)
	}

	return &dnsResponse{question: q.question, answers: nil, relayed: nil, opt: nil, id: q.id, flags: flags}
}

// reject answers a query the server would not parse, as miekg/dns did: the
// request's own header bits, QR set and AA and Z cleared, the opcode kept for NOTIMP.
func (q *dnsQuery) reject(rcode int) *dnsResponse {
	flags := q.flags&^(flagAA|flagZ|opcodeMask|rcodeMask) | flagQR | uint16(rcode&rcodeMask)
	if rcode == rcodeNotImplemented {
		flags |= q.flags & opcodeMask
	}

	return &dnsResponse{question: q.question, answers: nil, relayed: nil, opt: nil, id: q.id, flags: flags}
}

// SECURITY: wire encodes the response to fit limit. One that does not fit becomes
// its header and question with TC set, plus the bare OPT record if that fits too,
// so the client retries over TCP and nothing is ever partly re-encoded.
func (r *dnsResponse) wire(limit int) []byte {
	if r.relayed != nil {
		if len(r.relayed) <= limit {
			return r.relayed
		}

		return r.truncated(limit)
	}

	if r.size(r.answers) > limit {
		return r.truncated(limit)
	}

	return r.encode(r.answers, r.flags, nil)
}

func (r *dnsResponse) truncated(limit int) []byte {
	opt := r.opt
	if r.size(nil)+len(opt) > limit {
		opt = nil
	}

	return r.encode(nil, r.flags|flagTC, opt)
}

// size is the encoded length with answers, measured before anything is built.
func (r *dnsResponse) size(answers []dnsRR) int {
	size := dnsHeaderLen
	if r.question != nil {
		size += len(r.question.wire) + 4
	}

	for _, rr := range answers {
		size += len(rr.name) + 10 + len(rr.rdata)
	}

	return size
}

func (r *dnsResponse) encode(answers []dnsRR, flags uint16, opt []byte) []byte {
	msg := make([]byte, dnsHeaderLen, r.size(answers)+len(opt))
	binary.BigEndian.PutUint16(msg[0:], r.id)
	binary.BigEndian.PutUint16(msg[2:], flags)

	if r.question != nil {
		binary.BigEndian.PutUint16(msg[4:], 1)
		msg = appendQuestion(msg, r.question)
	}

	binary.BigEndian.PutUint16(msg[6:], uint16(len(answers))) //nolint:gosec // capped at dnsMaxAnswerRecords

	for _, rr := range answers {
		msg = append(msg, rr.name...)
		msg = binary.BigEndian.AppendUint16(msg, rr.rtype)
		msg = binary.BigEndian.AppendUint16(msg, rr.class)
		msg = binary.BigEndian.AppendUint32(msg, rr.ttl)
		msg = binary.BigEndian.AppendUint16(msg, uint16(len(rr.rdata))) //nolint:gosec // record data from a message
		msg = append(msg, rr.rdata...)
	}

	if opt != nil {
		binary.BigEndian.PutUint16(msg[10:], 1)
		msg = append(msg, opt...)
	}

	return msg
}

// frameTCP prefixes msg with its length, refusing one the prefix cannot hold.
func frameTCP(msg []byte) ([]byte, error) {
	if len(msg) > dnsMaxMsgSize {
		return nil, errDNSTooLong
	}

	frame := make([]byte, 0, 2+len(msg))
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(msg))) //nolint:gosec // checked against 65535 above

	return append(frame, msg...), nil
}
