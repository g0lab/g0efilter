//nolint:testpackage // Exercises the unexported DNS wire format.
package filter

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func header(id, flags, qd, an, ns, ar uint16) []byte {
	b := make([]byte, 0, dnsHeaderLen)
	for _, v := range []uint16{id, flags, qd, an, ns, ar} {
		b = binary.BigEndian.AppendUint16(b, v)
	}

	return b
}

type rejectCase struct {
	name     string
	msg      []byte
	action   queryAction
	flags    uint16 // of the reply, when there is one
	question bool
}

func rejectCases() []rejectCase {
	question := []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0, 1}
	badOption := []byte{0, 0, 41, 2, 0, 0, 0, 0, 0, 0, 4, 0, 8, 0, 9}

	return []rejectCase{
		{"a packet shorter than a header", []byte{1, 2, 3}, queryIgnore, 0, false},
		{"a response", append(header(1, flagQR, 1, 0, 0, 0), question...), queryIgnore, 0, false},
		{
			"an UPDATE keeps its opcode in NOTIMP", append(header(1, 5<<11|flagRD|flagZ, 1, 0, 0, 0), question...),
			queryNotImp, flagQR | 5<<11 | flagRD | rcodeNotImplemented, false,
		},
		{
			"two questions", append(header(1, flagRD|flagCD, 2, 0, 0, 0), question...),
			queryFormErr, flagQR | flagRD | flagCD | rcodeFormatError, false,
		},
		{"two answers", append(header(1, 0, 1, 2, 0, 0), question...), queryFormErr, flagQR | rcodeFormatError, false},
		{
			"three additional records", append(header(1, 0, 1, 0, 0, 3), question...),
			queryFormErr, flagQR | rcodeFormatError, false,
		},
		{
			"a NOTIFY, which a recursive proxy has no zone for", append(header(1, 4<<11|flagAA, 1, 0, 0, 0), question...),
			queryNotImp, flagQR | 4<<11 | rcodeNotImplemented, false,
		},
		{
			"a question that loops", append(header(1, flagRD, 1, 0, 0, 0), 0xc0, 0x0c),
			queryFormErr, flagQR | flagRD | rcodeFormatError, false,
		},
		{
			"a qtype cut to one octet", append(header(1, 0, 1, 0, 0, 0), 1, 'a', 0, 0),
			queryFormErr, flagQR | rcodeFormatError, false,
		},
		{
			"a class cut to one octet", append(header(1, 0, 1, 0, 0, 0), 1, 'a', 0, 0, 1, 0),
			queryFormErr, flagQR | rcodeFormatError, false,
		},
		{
			"an EDNS0 option overrunning its record",
			append(append(header(1, flagRD, 1, 0, 0, 1), question...), badOption...),
			queryFormErr, flagQR | flagRD | rcodeFormatError, true,
		},
	}
}

// RFC 6891 section 6.1.1: a query with more than one OPT record gets FORMERR, where
// miekg/dns quietly kept the last.
func TestAQueryWithTwoOPTRecordsGetsFORMERR(t *testing.T) {
	t.Parallel()

	question := []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0, 1}
	opt := []byte{0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0}

	if _, action := parseQuery(slices.Concat(header(1, flagRD, 1, 0, 0, 1), question, opt)); action != queryAccept {
		t.Fatalf("one OPT record: action = %d, want it accepted", action)
	}

	query, action := parseQuery(slices.Concat(header(1, flagRD, 1, 0, 0, 2), question, opt, opt))
	if action != queryFormErr {
		t.Fatalf("two OPT records: action = %d, want FORMERR", action)
	}

	if got := be16(query.reject(rcodeFormatError).wire(dnsMinUDPSize), 2); got != flagQR|flagRD|rcodeFormatError {
		t.Errorf("reply flags = %#04x, want FORMERR", got)
	}
}

// Each query keeps the answer miekg/dns's server gave it, down to the header bits.
func TestQueriesTheServerRejectsGetMiekgsAnswer(t *testing.T) {
	t.Parallel()

	cases := rejectCases()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			query, action := parseQuery(tc.msg)
			if action != tc.action {
				t.Fatalf("action = %d, want %d", action, tc.action)
			}

			if action == queryIgnore || action == queryAccept {
				return
			}

			rcode := rcodeFormatError
			if action == queryNotImp {
				rcode = rcodeNotImplemented
			}

			reply := query.reject(rcode).wire(dnsMinUDPSize)
			if got := be16(reply, 2); got != tc.flags {
				t.Errorf("reply flags = %#04x, want %#04x", got, tc.flags)
			}

			if got := be16(reply, 4) == 1; got != tc.question {
				t.Errorf("reply has a question = %v, want %v", got, tc.question)
			}
		})
	}
}

// A query of just a header has no question; miekg/dns's ServeMux refused it as
// SetRcode did, carrying only RD and CD over, before any handler ran.
func TestAHeaderAloneIsRefusedBeforeTheHandler(t *testing.T) {
	t.Parallel()

	query, action := parseQuery(header(9, flagRD|flagCD, 1, 0, 0, 0))
	if action != queryAccept || query.question != nil {
		t.Fatalf("action %d question %v, want accept with none", action, query.question)
	}

	logs := &lockedBuffer{}
	handler := createDNSHandler(patternRules(nil), Options{Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	w := &mockDNSResponseWriter{}

	newDNSServer("udp", "127.0.0.1:0", handler).answer(w, query, action)

	if reply := w.responses[0].wire(dnsMinUDPSize); be16(reply, 2) != flagQR|flagRD|flagCD|rcodeRefused {
		t.Errorf("reply flags = %#04x", be16(reply, 2))
	}

	if logs.String() != "" {
		t.Errorf("the handler ran: %s", logs.String())
	}
}

// Queries miekg/dns read leniently are still read: a question cut short, and
// records promised but missing.
func TestQueriesMiekgAcceptedAreAccepted(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		msg          []byte
		qtype, class uint16
	}{
		"a question cut after its name has type 0": {append(header(9, 0, 1, 0, 0, 0), 1, 'a', 0), 0, 0},
		"a question that ends after its type":      {append(header(9, 0, 1, 0, 0, 0), 1, 'a', 0, 0, 1), typeA, 0},
		"records promised but missing":             {append(header(9, 0, 1, 1, 1, 2), 1, 'a', 0, 0, 1, 0, 1), typeA, 1},
	}

	for name, tc := range cases {
		query, action := parseQuery(tc.msg)
		if action != queryAccept || query.question.qtype != tc.qtype || query.question.class != tc.class ||
			query.opt != nil {
			t.Errorf("%s: action %d question %+v opt %+v", name, action, query.question, query.opt)
		}
	}
}

// A name ends after the first pointer it follows, wherever the pointer leads.
func TestANameEndsAfterItsFirstPointer(t *testing.T) {
	t.Parallel()

	msg := []byte{0xc0, 0x04, 0xff, 0xff, 1, 'a', 0}

	wire, name, next, err := readName(msg, 0)
	if err != nil || name != "a." || next != 2 || !bytes.Equal(wire, []byte{1, 'a', 0}) {
		t.Errorf("readName = %x %q %d %v, want a. ending at 2", wire, name, next, err)
	}
}

// A hostile name reaches the logs escaped and is refused, never parsed as a dot.
func TestAQnameWithAnEmbeddedDotIsEscapedAndRefused(t *testing.T) {
	t.Parallel()

	question := []byte{3, 'a', '.', 'b', 1, 0x07, 0, 0, 1, 0, 1}

	query, action := parseQuery(append(header(9, flagRD, 1, 0, 0, 0), question...))
	if action != queryAccept {
		t.Fatalf("action = %d", action)
	}

	if want := `a\.b.\007.`; query.question.name != want {
		t.Errorf("name = %q, want %q", query.question.name, want)
	}

	w := &mockDNSResponseWriter{}
	createDNSHandler(patternRules(nil), Options{DefaultAllow: true}).handle(w, query)

	// dnsmessage refuses such a name, so the reply is checked on the wire: REFUSED,
	// echoing the question exactly as it came.
	reply := w.responses[0].wire(dnsMinUDPSize)
	if be16(reply, 2)&rcodeMask != rcodeRefused || !bytes.Equal(reply[dnsHeaderLen:], question) {
		t.Errorf("reply %x, want REFUSED echoing the question", reply)
	}
}

func TestTheClientsEDNS0SizeBoundsItsUDPReplies(t *testing.T) {
	t.Parallel()

	for size, want := range map[uint16]int{0: 512, 100: 512, 1232: 1232, 4096: 4096} {
		query, _ := parseQuery(queryPacket(t, "example.com.", typeA, size))
		if got := query.udpLimit(); got != want {
			t.Errorf("EDNS0 size %d: limit %d, want %d", size, got, want)
		}
	}
}

// The upstream sees the question the policy decided on and the client's OPT record.
func TestAForwardedQueryCarriesTheQuestionAndOPTUnderAFreshID(t *testing.T) {
	t.Parallel()

	client := queryPacket(t, "Mixed.Example.com.", typeAAAA, 1232)
	query, _ := parseQuery(client)

	forwarded := unpackMessage(t, query.upstreamPacket(0xbeef))
	if forwarded.ID != 0xbeef || !forwarded.RecursionDesired {
		t.Errorf("header = %+v", forwarded.Header)
	}

	if len(forwarded.Questions) != 1 || forwarded.Questions[0].Name.String() != "Mixed.Example.com." ||
		forwarded.Questions[0].Type != dnsmessage.TypeAAAA {
		t.Errorf("questions = %v", forwarded.Questions)
	}

	if len(forwarded.Additionals) != 1 || forwarded.Additionals[0].Header.Class != 1232 {
		t.Errorf("additionals = %v", forwarded.Additionals)
	}
}

// A reply too big for a UDP client is cut to its header and question with TC set,
// whatever records it held, so no partial re-encoding can corrupt it.
func TestAnOversizedReplyIsTruncatedToItsQuestion(t *testing.T) {
	t.Parallel()

	query, _ := parseQuery(queryPacket(t, "big.example.", typeA, 0))

	answers := make([]dnsmessage.Resource, 0, 40)
	for range 40 {
		answers = append(answers, resourceA(t, "big.example.", "192.0.2.1", 60))
	}

	reply := parsedReply(t, query, answers...)
	resp := relayReply(query, reply)

	if full := resp.wire(dnsMaxMsgSize); !bytes.Equal(full[2:], reply.msg[2:]) {
		t.Error("a reply that fits must relay byte for byte apart from the ID")
	}

	cut := unpackMessage(t, resp.wire(dnsMinUDPSize))
	if !cut.Truncated || len(cut.Answers) != 0 || len(cut.Questions) != 1 || cut.ID != query.id {
		t.Errorf("truncated reply = %+v", cut)
	}
}
