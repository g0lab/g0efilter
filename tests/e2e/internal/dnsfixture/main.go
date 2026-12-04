// Command dnsfixture is the e2e suite's controllable DNS upstream. It answers A
// queries from a records file it rereads for every query, and serves HTTP so a phase
// can tell whether the agent opened its address.
//
//	dnsfixture serve RECORDS DNS_ADDR [HTTP_ADDR]
//	dnsfixture query SERVER NAME
//
// Each records line is QNAME OWNER TYPE VALUE, TYPE being A or CNAME and an OWNER of
// @ meaning QNAME. A query for QNAME gets every record listed for it, in order, so an
// answer can carry a record off its own chain; other types get an empty answer and
// unlisted names NXDOMAIN.
// query exits 0 once any reply arrives and 2 when none does within two seconds.
package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

const (
	typeA         = 1
	typeCNAME     = 5
	classIN       = 1
	answerTTL     = 60
	rcodeNXDomain = 3
	headerLen     = 12
	maxLabel      = 63
	queryTimeout  = 2 * time.Second
	exitNoReply   = 2
)

var (
	errMalformed = errors.New("malformed DNS message")
	errRecord    = errors.New("bad records line")
	errUsage     = errors.New("usage: dnsfixture serve RECORDS DNS_ADDR [HTTP_ADDR] | query SERVER NAME")
)

func main() {
	args := os.Args[1:]

	switch {
	case len(args) == 3 && args[0] == "query":
		os.Exit(query(args[1], args[2]))
	case (len(args) == 3 || len(args) == 4) && args[0] == "serve":
		err := serve(context.Background(), args[1], args[2], args[3:])
		_, _ = fmt.Fprintln(os.Stderr, "dnsfixture:", err)

		os.Exit(1)
	default:
		_, _ = fmt.Fprintln(os.Stderr, errUsage)

		os.Exit(1)
	}
}

func serve(ctx context.Context, records, dnsAddr string, httpAddr []string) error {
	conn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", dnsAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", dnsAddr, err)
	}

	if len(httpAddr) == 1 {
		listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", httpAddr[0])
		if err != nil {
			return fmt.Errorf("listen %s: %w", httpAddr[0], err)
		}

		server := &http.Server{
			ReadHeaderTimeout: 5 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("dnsfixture\n"))
			}),
		}

		go func() { _ = server.Serve(listener) }()
	}

	_, _ = fmt.Fprintln(os.Stdout, "dnsfixture.ready")

	buf := make([]byte, 4096)

	for {
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			return fmt.Errorf("read: %w", err)
		}

		reply, err := answer(records, buf[:n])
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "dnsfixture:", err)

			continue
		}

		_, _ = conn.WriteTo(reply, peer)
	}
}

func answer(records string, msg []byte) ([]byte, error) {
	if len(msg) < headerLen || msg[2]&0x80 != 0 || binary.BigEndian.Uint16(msg[4:]) != 1 {
		return nil, errMalformed
	}

	name, end, err := readName(msg, headerLen)
	if err != nil || end+4 > len(msg) {
		return nil, errMalformed
	}

	data, err := os.ReadFile(records) //nolint:gosec // the path the suite passed
	if err != nil {
		return nil, fmt.Errorf("read records: %w", err)
	}

	found, answers, err := lookup(string(data), name, binary.BigEndian.Uint16(msg[end:]))
	if err != nil {
		return nil, err
	}

	// QR, AA and RA set; the query's opcode and RD bits echoed.
	flags := 0x8480 | binary.BigEndian.Uint16(msg[2:])&0x7900
	if !found {
		flags |= rcodeNXDomain
	}

	reply := make([]byte, headerLen, 512)
	copy(reply, msg[:2])
	binary.BigEndian.PutUint16(reply[2:], flags)
	binary.BigEndian.PutUint16(reply[4:], 1)
	binary.BigEndian.PutUint16(reply[6:], uint16(len(answers))) //nolint:gosec // a handful of records
	reply = append(reply, msg[headerLen:end+4]...)

	for _, rr := range answers {
		reply = append(reply, rr...)
	}

	return reply, nil
}

// readName reads an uncompressed query name, lowercased, and the offset past it.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string

	for off < len(msg) {
		size := int(msg[off])
		off++

		if size == 0 {
			return strings.ToLower(strings.Join(labels, ".")), off, nil
		}

		if size > maxLabel || off+size > len(msg) {
			break
		}

		labels = append(labels, string(msg[off:off+size]))
		off += size
	}

	return "", 0, errMalformed
}

func lookup(records, name string, qtype uint16) (bool, [][]byte, error) {
	found := false

	var answers [][]byte

	for line := range strings.SplitSeq(records, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		if len(fields) != 4 {
			return false, nil, fmt.Errorf("%w: %q", errRecord, line)
		}

		if !strings.EqualFold(fields[0], name) {
			continue
		}

		found = true

		if qtype != typeA {
			continue
		}

		owner := fields[1]
		if owner == "@" {
			owner = fields[0]
		}

		rr, err := record(owner, fields[2], fields[3])
		if err != nil {
			return false, nil, err
		}

		answers = append(answers, rr)
	}

	return found, answers, nil
}

func record(owner, kind, value string) ([]byte, error) {
	var (
		rtype uint16
		rdata []byte
	)

	switch kind {
	case "A":
		addr, err := netip.ParseAddr(value)
		if err != nil || !addr.Is4() {
			return nil, fmt.Errorf("%w: A %q", errRecord, value)
		}

		rtype, rdata = typeA, addr.AsSlice()
	case "CNAME":
		rtype, rdata = typeCNAME, encodeName(value)
	default:
		return nil, fmt.Errorf("%w: type %q", errRecord, kind)
	}

	rr := encodeName(owner)
	rr = binary.BigEndian.AppendUint16(rr, rtype)
	rr = binary.BigEndian.AppendUint16(rr, classIN)
	rr = binary.BigEndian.AppendUint32(rr, answerTTL)
	rr = binary.BigEndian.AppendUint16(rr, uint16(len(rdata))) //nolint:gosec // an address or a short name

	return append(rr, rdata...), nil
}

func encodeName(name string) []byte {
	var out []byte

	for label := range strings.SplitSeq(strings.TrimSuffix(name, "."), ".") {
		out = append(out, byte(len(label))) //nolint:gosec // the suite's own short names
		out = append(out, label...)
	}

	return append(out, 0)
}

func query(server, name string) int {
	reply, err := exchange(server, name)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stdout, "no reply:", err)

		return exitNoReply
	}

	_, _ = fmt.Fprintf(os.Stdout, "reply rcode=%d answers=%d\n",
		reply[3]&0x0f, binary.BigEndian.Uint16(reply[6:]))

	return 0
}

func exchange(server, name string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()

	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", server)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", server, err)
	}

	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(queryTimeout))

	msg := make([]byte, headerLen, 512)
	_, _ = rand.Read(msg[:2])
	binary.BigEndian.PutUint16(msg[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(msg[4:], 1)
	msg = append(msg, encodeName(name)...)
	msg = binary.BigEndian.AppendUint16(msg, typeA)
	msg = binary.BigEndian.AppendUint16(msg, classIN)

	_, err = conn.Write(msg)
	if err != nil {
		return nil, fmt.Errorf("send: %w", err)
	}

	buf := make([]byte, 4096)

	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, fmt.Errorf("read: %w", err)
		}

		if n >= headerLen && buf[0] == msg[0] && buf[1] == msg[1] && buf[2]&0x80 != 0 {
			return buf[:n], nil
		}
	}
}
