// Command dnsfixture is the e2e suite's controllable DNS upstream. It answers A
// queries from a records file it rereads for every query, and serves HTTP so a phase
// can tell whether the agent opened its address.
//
//	dnsfixture serve RECORDS DNS_ADDR [HTTP_ADDR...]
//	dnsfixture query SERVER NAME
//	dnsfixture query-tcp SERVER NAME
//	dnsfixture dial HOST:PORT
//	dnsfixture pipeline HOST:PORT HOST...
//	dnsfixture bulk URL CAFILE
//	dnsfixture rate URL CAFILE REQUESTS CONCURRENCY
//	dnsfixture stress URL CAFILE REQUESTS CONCURRENCY BULK_URL STREAMS
//
// Each records line is QNAME OWNER TYPE VALUE, TYPE being A or CNAME and an OWNER of
// @ meaning QNAME. A query for QNAME gets every record listed for it, in order, so an
// answer can carry a record off its own chain; other types get an empty answer and
// unlisted names NXDOMAIN.
// query exits 0 once any reply arrives and 2 when none does within two seconds;
// query-tcp asks over TCP and also prints each A address answered. dial exits 0
// once a TCP connection opens and 2 when none does within two seconds. pipeline
// sends one GET per HOST on a single connection, then prints each response's status.
// An HTTP_ADDR of tls:ADDR serves HTTPS with cert.pem and key.pem beside RECORDS,
// and /bytes/N answers N zero bytes. bulk prints the rate one GET of URL downloads
// at, and rate how many GETs a second complete, each on a new connection. stress
// runs rate while STREAMS downloads of BULK_URL repeat, and prints both rates.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	// pipelineTimeout bounds a pipelined exchange with a server across the internet.
	pipelineTimeout = 10 * time.Second
	benchTimeout    = 2 * time.Minute
)

var (
	errMalformed = errors.New("malformed DNS message")
	errStatus    = errors.New("unexpected status")
	errRecord    = errors.New("bad records line")
	errUsage     = errors.New("usage: dnsfixture serve RECORDS DNS_ADDR [HTTP_ADDR ...] | query SERVER NAME | " +
		"query-tcp SERVER NAME | dial HOST:PORT | pipeline HOST:PORT HOST [HOST] | bulk URL CAFILE | " +
		"rate URL CAFILE REQUESTS CONCURRENCY | stress URL CAFILE REQUESTS CONCURRENCY BULK_URL STREAMS")
)

func main() {
	args := os.Args[1:]

	switch {
	case len(args) == 3 && args[0] == "query":
		os.Exit(query(args[1], args[2]))
	case len(args) == 3 && args[0] == "query-tcp":
		os.Exit(queryTCP(args[1], args[2]))
	case len(args) == 2 && args[0] == "dial":
		os.Exit(dial(args[1]))
	case len(args) >= 3 && args[0] == "pipeline":
		os.Exit(pipeline(args[1], args[2:]))
	case len(args) == 3 && args[0] == "bulk":
		os.Exit(bulk(args[1], args[2]))
	case len(args) == 5 && args[0] == "rate":
		os.Exit(rate(args[1], args[2], args[3], args[4]))
	case len(args) == 7 && args[0] == "stress":
		os.Exit(stress(args[1:]))
	case len(args) >= 3 && args[0] == "serve":
		err := serve(context.Background(), args[1], args[2], args[3:])
		_, _ = fmt.Fprintln(os.Stderr, "dnsfixture:", err)

		os.Exit(1)
	default:
		_, _ = fmt.Fprintln(os.Stderr, errUsage)

		os.Exit(1)
	}
}

func serve(ctx context.Context, records, dnsAddr string, httpAddrs []string) error {
	conn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", dnsAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", dnsAddr, err)
	}

	for _, addr := range httpAddrs {
		err = serveHTTP(ctx, filepath.Dir(records), addr)
		if err != nil {
			return err
		}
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

	msg := queryMessage(name)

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

func queryMessage(name string) []byte {
	msg := make([]byte, headerLen, 512)
	_, _ = rand.Read(msg[:2])
	binary.BigEndian.PutUint16(msg[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(msg[4:], 1)
	msg = append(msg, encodeName(name)...)
	msg = binary.BigEndian.AppendUint16(msg, typeA)

	return binary.BigEndian.AppendUint16(msg, classIN)
}

func queryTCP(server, name string) int {
	reply, err := exchangeTCP(server, name)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stdout, "no reply:", err)

		return exitNoReply
	}

	_, _ = fmt.Fprintf(os.Stdout, "reply rcode=%d answers=%d\n",
		reply[3]&0x0f, binary.BigEndian.Uint16(reply[6:]))

	addrs, err := answerAddresses(reply)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stdout, "unreadable reply:", err)

		return 1
	}

	for _, addr := range addrs {
		_, _ = fmt.Fprintln(os.Stdout, "A", addr)
	}

	return 0
}

// exchangeTCP sends one query framed by its two-byte length, as RFC 1035 4.2.2 has it.
func exchangeTCP(server, name string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()

	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", server, err)
	}

	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(queryTimeout))

	msg := queryMessage(name)

	framed := binary.BigEndian.AppendUint16(nil, uint16(len(msg))) //nolint:gosec // one short name

	_, err = conn.Write(append(framed, msg...))
	if err != nil {
		return nil, fmt.Errorf("send: %w", err)
	}

	var size [2]byte

	_, err = io.ReadFull(conn, size[:])
	if err != nil {
		return nil, fmt.Errorf("read length: %w", err)
	}

	reply := make([]byte, binary.BigEndian.Uint16(size[:]))

	_, err = io.ReadFull(conn, reply)
	if err != nil {
		return nil, fmt.Errorf("read reply: %w", err)
	}

	if len(reply) < headerLen || reply[0] != msg[0] || reply[1] != msg[1] || reply[2]&0x80 == 0 {
		return nil, errMalformed
	}

	return reply, nil
}

// answerAddresses reads the A records of a reply's answer section; a forwarded reply
// may compress its names, so they are skipped rather than read.
func answerAddresses(msg []byte) ([]string, error) {
	off, err := skipName(msg, headerLen)
	if err != nil || off+4 > len(msg) {
		return nil, errMalformed
	}

	off += 4

	var addrs []string

	for range binary.BigEndian.Uint16(msg[6:]) {
		off, err = skipName(msg, off)
		if err != nil || off+10 > len(msg) {
			return nil, errMalformed
		}

		rtype := binary.BigEndian.Uint16(msg[off:])
		size := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10

		if off+size > len(msg) {
			return nil, errMalformed
		}

		if rtype == typeA && size == net.IPv4len {
			addrs = append(addrs, netip.AddrFrom4([4]byte(msg[off:off+size])).String())
		}

		off += size
	}

	return addrs, nil
}

func skipName(msg []byte, off int) (int, error) {
	for off < len(msg) {
		size := int(msg[off])

		switch {
		case size == 0:
			return off + 1, nil
		case size&0xc0 == 0xc0:
			return off + 2, nil
		case size > maxLabel:
			return 0, errMalformed
		}

		off += 1 + size
	}

	return 0, errMalformed
}

func dial(addr string) int {
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()

	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stdout, "no connection:", err)

		return exitNoReply
	}

	_ = conn.Close()

	_, _ = fmt.Fprintln(os.Stdout, "connected")

	return 0
}

// pipeline writes every request before reading, as a pipelining client does, then
// half-closes so the server answers what it received and closes.
func pipeline(addr string, hosts []string) int {
	conn, err := (&net.Dialer{Timeout: queryTimeout}).Dial("tcp", addr)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stdout, "no connection:", err)

		return exitNoReply
	}

	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(pipelineTimeout))

	var requests strings.Builder
	for _, host := range hosts {
		_, _ = fmt.Fprintf(&requests, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", host)
	}

	_, err = io.WriteString(conn, requests.String())
	if err != nil {
		_, _ = fmt.Fprintln(os.Stdout, "send:", err)

		return 1
	}

	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}

	reader := bufio.NewReader(conn)

	for range hosts {
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			break
		}

		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()

		_, _ = fmt.Fprintln(os.Stdout, "response", resp.Status)
	}

	return 0
}

func serveHTTP(ctx context.Context, dir, addr string) error {
	tlsAddr, secure := strings.CutPrefix(addr, "tls:")
	if secure {
		addr = tlsAddr
	}

	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}

	if secure {
		cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
		if err != nil {
			return fmt.Errorf("load the TLS key pair: %w", err)
		}

		listener = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	}

	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(handle)}

	go func() { _ = server.Serve(listener) }()

	return nil
}

func handle(w http.ResponseWriter, r *http.Request) {
	size, err := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/bytes/"), 10, 64)
	if !strings.HasPrefix(r.URL.Path, "/bytes/") || err != nil || size < 0 {
		_, _ = w.Write([]byte("dnsfixture\n"))

		return
	}

	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))

	_, _ = io.CopyN(w, zeros{}, size)
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)

	return len(p), nil
}

// client trusts only CAFILE, as any server's certificate would verify, and resolves
// rawURL's host once, so a run measures connections, not the DNS proxy's rate limit.
func client(rawURL, caFile string, keepAlive bool) (*http.Client, error) {
	pem, err := os.ReadFile(caFile) //nolint:gosec // the path the suite passed
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", caFile, err)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%w: no certificate in %s", errMalformed, caFile)
	}

	target, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", rawURL, err)
	}

	addrs, err := net.DefaultResolver.LookupHost(context.Background(), target.Hostname())
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("resolve %s: %w", target.Hostname(), err)
	}

	dialer := &net.Dialer{Timeout: queryTimeout}

	return &http.Client{
		Timeout: benchTimeout,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			DisableKeepAlives: !keepAlive,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, splitErr := net.SplitHostPort(addr)
				if splitErr != nil {
					return nil, fmt.Errorf("split %s: %w", addr, splitErr)
				}

				return dialer.DialContext(ctx, network, net.JoinHostPort(addrs[0], port))
			},
		},
	}, nil
}

func bulk(rawURL, caFile string) int {
	c, err := client(rawURL, caFile, true)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stdout, err)

		return 1
	}

	start := time.Now()

	resp, err := c.Get(rawURL) //nolint:gosec,noctx // the suite's own URL, bounded by the client's timeout
	if err != nil {
		_, _ = fmt.Fprintln(os.Stdout, "get:", err)

		return 1
	}

	defer func() { _ = resp.Body.Close() }()

	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || n != resp.ContentLength {
		_, _ = fmt.Fprintf(os.Stdout, "read %d of %d bytes, status %d: %v\n", n, resp.ContentLength, resp.StatusCode, err)

		return 1
	}

	_, _ = fmt.Fprintf(os.Stdout, "bytes_per_second %.0f\n", float64(n)/time.Since(start).Seconds())

	return 0
}

func rate(rawURL, caFile, requests, concurrency string) int {
	total, errTotal := strconv.Atoi(requests)
	workers, errWorkers := strconv.Atoi(concurrency)

	c, err := client(rawURL, caFile, false)
	if err != nil || errTotal != nil || errWorkers != nil || total < 1 || workers < 1 {
		_, _ = fmt.Fprintln(os.Stdout, "bad arguments:", err, errTotal, errWorkers)

		return 1
	}

	jobs := make(chan struct{}, total)
	for range total {
		jobs <- struct{}{}
	}

	close(jobs)

	failures := make(chan error, total)
	start := time.Now()

	var wg sync.WaitGroup

	for range workers {
		wg.Go(func() {
			for range jobs {
				failures <- fetch(c, rawURL)
			}
		})
	}

	wg.Wait()
	close(failures)

	elapsed := time.Since(start)

	for err := range failures {
		if err != nil {
			_, _ = fmt.Fprintln(os.Stdout, "request:", err)

			return 1
		}
	}

	_, _ = fmt.Fprintf(os.Stdout, "requests_per_second %.1f\n", float64(total)/elapsed.Seconds())

	return 0
}

func fetch(c *http.Client, rawURL string) error {
	resp, err := c.Get(rawURL) //nolint:gosec,noctx // the suite's own URL, bounded by the client's timeout
	if err != nil {
		return fmt.Errorf("get %s: %w", rawURL, err)
	}

	defer func() { _ = resp.Body.Close() }()

	_, err = io.Copy(io.Discard, resp.Body)
	if err != nil {
		return fmt.Errorf("read %s: %w", rawURL, err)
	}

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w %d from %s", errStatus, resp.StatusCode, rawURL)
	}

	return nil
}

// stress is rate under load: STREAMS bulk downloads repeat until the requests finish.
func stress(args []string) int {
	rawURL, caFile, bulkURL := args[0], args[1], args[4]

	streams, err := strconv.Atoi(args[5])
	if err != nil || streams < 1 {
		_, _ = fmt.Fprintln(os.Stdout, "bad STREAMS:", args[5])

		return 1
	}

	c, err := client(bulkURL, caFile, true)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stdout, err)

		return 1
	}

	ctx, cancel := context.WithCancel(context.Background())

	var (
		wg    sync.WaitGroup
		bytes atomic.Int64
	)

	start := time.Now()

	for range streams {
		wg.Go(func() {
			for ctx.Err() == nil {
				_ = download(ctx, c, bulkURL, &bytes)
			}
		})
	}

	code := rate(rawURL, caFile, args[2], args[3])

	cancel()
	wg.Wait()

	if code == 0 {
		_, _ = fmt.Fprintf(os.Stdout, "bytes_per_second %.0f\n", float64(bytes.Load())/time.Since(start).Seconds())
	}

	return code
}

// download reads rawURL until it ends or ctx stops it, counting what arrived.
func download(ctx context.Context, c *http.Client, rawURL string, count *atomic.Int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil) //nolint:gosec // the suite's own URL
	if err != nil {
		return fmt.Errorf("request %s: %w", rawURL, err)
	}

	resp, err := c.Do(req) //nolint:gosec // the suite's own URL
	if err != nil {
		return fmt.Errorf("get %s: %w", rawURL, err)
	}

	defer func() { _ = resp.Body.Close() }()

	n, err := io.Copy(io.Discard, resp.Body)
	count.Add(n)

	if err != nil {
		return fmt.Errorf("read %s: %w", rawURL, err)
	}

	return nil
}
