package filter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/g0lab/g0efilter/agent/recovery"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Limits on the proxy's own work, so a flood degrades to dropped queries rather
// than unbounded goroutines and memory. The timeouts are miekg/dns's.
const (
	dnsUDPWorkers     = 1024
	dnsTCPConns       = 256
	dnsTCPMaxQueries  = 128
	dnsTCPFirstRead   = 2 * time.Second
	dnsTCPIdle        = 8 * time.Second
	dnsTCPWrite       = 2 * time.Second
	dnsOverloadLogGap = 10 * time.Second
	// A UDP query bigger than this is read cut short, as miekg/dns read past 512,
	// and so gets FORMERR; a real query is a few hundred octets.
	dnsMaxUDPQuerySize = 4096
	dnsAcceptRetry     = 10 * time.Millisecond
)

// dnsWriter sends the one reply a query gets.
type dnsWriter interface {
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	Reply(resp *dnsResponse) error
}

// dnsServer serves one transport of the DNS proxy.
type dnsServer struct {
	handler  *dnsHandler
	logger   *slog.Logger
	udp      *net.UDPConn
	tcp      net.Listener
	conns    map[net.Conn]struct{}
	started  chan struct{}
	done     chan struct{}
	slots    chan struct{}
	proto    string
	addr     string
	inflight sync.WaitGroup
	mu       sync.Mutex
	dropped  atomic.Int64
	lastLog  atomic.Int64
	// The TCP read timeouts, fields so tests can shorten them.
	firstRead time.Duration
	idle      time.Duration
	closing   bool
}

func newDNSServer(proto, addr string, handler *dnsHandler) *dnsServer {
	workers := dnsUDPWorkers
	if proto == "tcp" {
		workers = dnsTCPConns
	}

	return &dnsServer{
		handler:   handler,
		logger:    handler.opts.Logger,
		conns:     make(map[net.Conn]struct{}),
		started:   make(chan struct{}),
		done:      make(chan struct{}),
		slots:     make(chan struct{}, workers),
		proto:     proto,
		addr:      addr,
		firstRead: dnsTCPFirstRead,
		idle:      dnsTCPIdle,
	}
}

func (s *dnsServer) serve(errCh chan<- error, opts Options) {
	go func() {
		defer close(s.done)

		err := recovery.Recovered(s.listenAndServe)
		if err == nil {
			err = fmt.Errorf("%w: %s", errDNSServerExited, s.proto)
		} else if opts.Logger != nil {
			opts.Logger.Error("dns.listen_"+s.proto+"_error", "addr", opts.ListenAddr, "err", err.Error())
		}

		errCh <- err
	}()
}

func (s *dnsServer) stop(ctx context.Context) {
	select {
	case <-s.done:
		return
	case <-s.started:
	case <-time.After(dnsStartWait):
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dnsShutdownTimeout)
	defer cancel()

	s.shutdown()

	select {
	case <-s.done:
	case <-shutdownCtx.Done():
	}

	s.mu.Lock()
	if s.udp != nil {
		_ = s.udp.Close()
	}
	s.mu.Unlock()
}

// shutdown unblocks every read; queries already being answered still get their
// reply, and the UDP socket closes once they have or the stop times out.
func (s *dnsServer) shutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.closing = true

	past := time.Unix(1, 0)

	if s.udp != nil {
		_ = s.udp.SetReadDeadline(past)
	}

	if s.tcp != nil {
		_ = s.tcp.Close()
	}

	for conn := range s.conns {
		_ = conn.SetReadDeadline(past)
	}
}

func (s *dnsServer) isClosing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.closing
}

func (s *dnsServer) listenAndServe() error {
	if s.proto == "tcp" {
		return s.serveTCP()
	}

	return s.serveUDP()
}

func (s *dnsServer) serveUDP() error {
	var lc net.ListenConfig

	pc, err := lc.ListenPacket(context.Background(), "udp", s.addr)
	if err != nil {
		return fmt.Errorf("listen udp %s: %w", s.addr, err)
	}

	conn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()

		return fmt.Errorf("listen udp %s: %w", s.addr, net.UnknownNetworkError("udp"))
	}

	err = setReplySourceOptions(conn)
	if err != nil {
		_ = conn.Close()

		return err
	}

	if !s.register(func() { s.udp = conn }) {
		_ = conn.Close()

		return nil
	}

	defer s.inflight.Wait()

	buf := make([]byte, dnsMaxUDPQuerySize)
	oob := make([]byte, replySourceOOBSize())

	for {
		n, oobn, _, remote, err := conn.ReadMsgUDP(buf, oob)
		if err != nil {
			if s.isClosing() {
				return nil
			}

			if transient(err) {
				continue
			}

			return fmt.Errorf("read udp: %w", err)
		}

		if n < dnsHeaderLen {
			continue
		}

		packet := append([]byte(nil), buf[:n]...)
		session := replySource(oob[:oobn])

		s.dispatch(func() { s.answerUDP(conn, packet, remote, session) })
	}
}

// register records the live socket unless a stop already began.
func (s *dnsServer) register(set func()) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closing {
		return false
	}

	set()
	close(s.started)

	return true
}

// dispatch runs work in a free slot, or drops it: the client retries, and a flood
// cannot grow the proxy's memory without bound.
func (s *dnsServer) dispatch(work func()) bool {
	select {
	case s.slots <- struct{}{}:
	default:
		s.noteOverload()

		return false
	}

	s.inflight.Go(func() {
		defer func() { <-s.slots }()
		defer recovery.Guard(s.logger, "dns")

		work()
	})

	return true
}

func (s *dnsServer) noteOverload() {
	s.dropped.Add(1)

	now := time.Now().UnixNano()

	last := s.lastLog.Load()
	if now-last < int64(dnsOverloadLogGap) || !s.lastLog.CompareAndSwap(last, now) {
		return
	}

	if s.logger != nil {
		s.logger.Warn("dns.overloaded", "component", "dns", "proto", s.proto, "dropped", s.dropped.Swap(0))
	}
}

func (s *dnsServer) answerUDP(conn *net.UDPConn, packet []byte, remote *net.UDPAddr, session []byte) {
	query, action := parseQuery(packet)

	writer := &udpWriter{conn: conn, remote: remote, session: session, limit: dnsMinUDPSize}
	if query != nil {
		writer.limit = query.udpLimit()
	}

	s.answer(writer, query, action)
}

func (s *dnsServer) answer(writer dnsWriter, query *dnsQuery, action queryAction) {
	switch action {
	case queryIgnore:
	case queryFormErr:
		_ = writer.Reply(query.reject(rcodeFormatError))
	case queryNotImp:
		_ = writer.Reply(query.reject(rcodeNotImplemented))
	case queryAccept:
		// miekg/dns's ServeMux refused a query with no question before any handler ran.
		if query.question == nil {
			_ = writer.Reply(query.reply(rcodeRefused))

			return
		}

		s.handler.handle(writer, query)
	}
}

func (s *dnsServer) serveTCP() error {
	var lc net.ListenConfig

	ln, err := lc.Listen(context.Background(), "tcp", s.addr)
	if err != nil {
		return fmt.Errorf("listen tcp %s: %w", s.addr, err)
	}

	if !s.register(func() { s.tcp = ln }) {
		_ = ln.Close()

		return nil
	}

	defer s.inflight.Wait()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.isClosing() {
				return nil
			}

			if transient(err) {
				time.Sleep(dnsAcceptRetry)

				continue
			}

			return fmt.Errorf("accept tcp: %w", err)
		}

		if !s.track(conn) {
			_ = conn.Close()

			continue
		}

		if !s.dispatch(func() { s.serveConn(conn) }) {
			s.untrack(conn)
			_ = conn.Close()
		}
	}
}

// transient reports errors miekg/dns's server read past: a timeout, or running out
// of descriptors or buffers for a moment.
func transient(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}

	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ECONNABORTED)
}

// armRead sets the next read's deadline unless a stop began. Under the lock it
// cannot overwrite the past deadline shutdown sets to unblock the read.
func (s *dnsServer) armRead(conn net.Conn, timeout time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closing {
		return false
	}

	_ = conn.SetReadDeadline(time.Now().Add(timeout))

	return true
}

func (s *dnsServer) track(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closing {
		return false
	}

	s.conns[conn] = struct{}{}

	return true
}

func (s *dnsServer) untrack(conn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.conns, conn)
}

// SECURITY: serveConn answers a connection's queries in order. Every read has a
// deadline, so a client that stalls mid-message or goes quiet loses its slot; a
// message is at most the 65535 octets its prefix can claim; zero length ends it.
func (s *dnsServer) serveConn(conn net.Conn) {
	defer func() {
		s.untrack(conn)
		_ = conn.Close()
	}()

	writer := &tcpWriter{conn: conn}
	timeout := s.firstRead

	for range dnsTCPMaxQueries {
		if !s.armRead(conn, timeout) {
			return
		}

		msg, err := readFramed(conn)
		if err != nil || len(msg) == 0 {
			return
		}

		query, action := parseQuery(msg)
		s.answer(writer, query, action)

		timeout = s.idle
	}
}

type udpWriter struct {
	conn    *net.UDPConn
	remote  *net.UDPAddr
	session []byte
	limit   int
}

func (w *udpWriter) LocalAddr() net.Addr  { return w.conn.LocalAddr() }
func (w *udpWriter) RemoteAddr() net.Addr { return w.remote }

func (w *udpWriter) Reply(resp *dnsResponse) error {
	_, _, err := w.conn.WriteMsgUDP(resp.wire(w.limit), w.session, w.remote)
	if err != nil {
		return fmt.Errorf("write udp reply: %w", err)
	}

	return nil
}

type tcpWriter struct {
	conn net.Conn
}

func (w *tcpWriter) LocalAddr() net.Addr  { return w.conn.LocalAddr() }
func (w *tcpWriter) RemoteAddr() net.Addr { return w.conn.RemoteAddr() }

func (w *tcpWriter) Reply(resp *dnsResponse) error {
	frame, err := frameTCP(resp.wire(dnsMaxMsgSize))
	if err != nil {
		return err
	}

	_ = w.conn.SetWriteDeadline(time.Now().Add(dnsTCPWrite))

	_, err = w.conn.Write(frame)
	if err != nil {
		return fmt.Errorf("write tcp reply: %w", err)
	}

	return nil
}

// setReplySourceOptions asks for each datagram's destination address. REDIRECT
// rewrote it, and the reply must leave from it for conntrack to undo the NAT.
func setReplySourceOptions(conn *net.UDPConn) error {
	err6 := ipv6.NewPacketConn(conn).SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true)
	err4 := ipv4.NewPacketConn(conn).SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true)

	if err6 != nil && err4 != nil {
		return fmt.Errorf("enable destination control messages: %w", err4)
	}

	return nil
}

func replySourceOOBSize() int {
	return max(len(ipv4.NewControlMessage(ipv4.FlagDst|ipv4.FlagInterface)),
		len(ipv6.NewControlMessage(ipv6.FlagDst|ipv6.FlagInterface)))
}

// replySource turns a datagram's control message into one that sends the reply
// from the address the query reached, as miekg/dns's SessionUDP did.
func replySource(oob []byte) []byte {
	var dst net.IP

	cm6 := new(ipv6.ControlMessage)
	if cm6.Parse(oob) == nil && cm6.Dst != nil {
		dst = cm6.Dst
	} else if cm4 := new(ipv4.ControlMessage); cm4.Parse(oob) == nil && cm4.Dst != nil {
		dst = cm4.Dst
	}

	if dst == nil {
		return nil
	}

	if dst.To4() == nil {
		return (&ipv6.ControlMessage{Src: dst}).Marshal()
	}

	return (&ipv4.ControlMessage{Src: dst}).Marshal()
}
