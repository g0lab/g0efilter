package filter

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"
)

// maxPendingResponses bounds the forwarded requests tracked while they await an
// answer. Pipelining deeper stops tracking, and a refusal then closes as before.
const maxPendingResponses = 128

// pendingResponses queues the methods of requests forwarded but not yet answered,
// so a refused request can wait until the backend has answered those before it.
type pendingResponses struct {
	mu       sync.Mutex
	methods  []string
	finished bool // nothing more will be forwarded
	lost     bool // the relay can no longer frame responses
	closed   bool
	excused  bool // the client left or was refused, so an upstream that never answers is no failure
	settled  chan struct{}
}

func newPendingResponses() *pendingResponses {
	return &pendingResponses{settled: make(chan struct{})}
}

// push records a request before its head is written, so its answer always finds it.
func (p *pendingResponses) push(method string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.methods) >= maxPendingResponses {
		p.loseLocked()
	}

	if !p.lost {
		p.methods = append(p.methods, method)
	}
}

// next is the method of the request the next final response answers.
func (p *pendingResponses) next() (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.lost || len(p.methods) == 0 {
		return "", false
	}

	return p.methods[0], true
}

// answered records that the oldest request's response reached the client whole.
func (p *pendingResponses) answered() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.methods) > 0 {
		p.methods = p.methods[1:]
	}

	p.settleLocked()
}

func (p *pendingResponses) lose() {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.loseLocked()
}

func (p *pendingResponses) loseLocked() {
	p.lost = true
	p.methods = nil
	p.settleLocked()
}

func (p *pendingResponses) excuse() {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.excused = true
}

func (p *pendingResponses) isExcused() bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.excused
}

// finish ends forwarding. The channel closes once every forwarded request is
// answered, or tracking is lost; tracked tells the two apart.
func (p *pendingResponses) finish() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.finished = true
	p.settleLocked()

	return p.settled
}

func (p *pendingResponses) tracked() bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	return !p.lost
}

func (p *pendingResponses) settleLocked() {
	if p.finished && !p.closed && (p.lost || len(p.methods) == 0) {
		p.closed = true
		close(p.settled)
	}
}

// defaultDrainLimit bounds how long a refused connection waits for the answers it owes,
// so a backend that stops responding cannot hold it for its whole lifetime.
const defaultDrainLimit = 30 * time.Second

// drainDeadline is when a refused connection stops waiting: the drain limit from now,
// or the connection's lifetime deadline, set when it was accepted at start, if sooner.
func drainDeadline(opts Options, start time.Time) time.Time {
	limit := opts.drainLimit
	if limit <= 0 {
		limit = defaultDrainLimit
	}

	deadline := time.Now().Add(limit)

	if opts.IdleTimeout > 0 {
		if end := start.Add(time.Duration(opts.IdleTimeout) * time.Millisecond); end.Before(deadline) {
			return end
		}
	}

	return deadline
}

// awaitAnswers holds a refused connection open until the backend has answered every
// request forwarded before the refusal: a server may drop them once it sees a FIN.
func awaitAnswers(backend net.Conn, pending *pendingResponses, relayDone <-chan struct{}, deadline time.Time) {
	// The relay's reads fail at the deadline, which also bounds the raw relay that
	// carries on when tracking was lost.
	_ = backend.SetReadDeadline(deadline)

	select {
	case <-pending.finish():
	case <-relayDone:
		return
	}

	// Every answer has been relayed, so wake the relay from waiting for another.
	if pending.tracked() {
		_ = backend.SetReadDeadline(time.Now())
	}
}

// relayResponses copies the backend's stream to the client, framing it for pending, and
// tells upgraded if a 101 came first. Its error is a backend that ended without a byte.
func relayResponses(conn net.Conn, backend net.Conn, upgraded chan<- bool, pending *pendingResponses) error {
	// SECURITY: every byte read off the backend reaches the client as it is read, so
	// framing only observes the stream and a response it cannot frame still arrives
	// intact. It decides only when a refused connection closes, never which requests
	// reach the server.
	br := bufio.NewReader(io.TeeReader(backend, conn))

	reported := false
	report := func(accepted bool) {
		if !reported {
			reported = true

			upgraded <- accepted // buffered, so it lands even if the request loop is gone
		}
	}

	defer func() {
		report(false)
		pending.lose()

		// br's buffer has reached the client already; the rest is spliceable.
		_, _ = io.Copy(conn, backend)
	}()

	_, err := br.Peek(1)
	if err != nil {
		if pending.isExcused() {
			return nil
		}

		return silentUpstream(err)
	}

	for {
		frame, err := readResponseHead(br, pending)
		if err != nil {
			return nil
		}

		if frame.status == http.StatusSwitchingProtocols {
			report(true)

			return nil
		}

		// A 1xx other than 101 is interim: the final response is still to come.
		if frame.status < http.StatusOK {
			continue
		}

		report(false)

		if !frame.tracked || !skipResponseBody(br, conn, backend, frame) {
			return nil
		}

		pending.answered()
	}
}

// responseFrame is how a response head frames its body (RFC 9112, section 6.3), for
// the request it answers when one is tracked.
type responseFrame struct {
	status  int
	method  string
	tracked bool
	noBody  bool
	chunked bool
	length  int64
}

func readResponseHead(br *bufio.Reader, pending *pendingResponses) (responseFrame, error) {
	head, err := readRawHTTPHeadBytes(br)
	if err != nil {
		return responseFrame{}, err
	}

	method, tracked := pending.next()

	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(head)), &http.Request{Method: method})
	if err != nil {
		return responseFrame{}, fmt.Errorf("parse HTTP response: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	return responseFrame{
		status:  resp.StatusCode,
		method:  method,
		tracked: tracked,
		noBody:  resp.Body == http.NoBody,
		chunked: slices.Contains(resp.TransferEncoding, "chunked"),
		length:  resp.ContentLength,
	}, nil
}

// skipResponseBody walks a final response's body, and reports false for one that
// runs until the server closes or cannot be framed.
func skipResponseBody(br *bufio.Reader, conn net.Conn, backend net.Conn, frame responseFrame) bool {
	skip := func(n int64) error { return skipBody(br, conn, backend, n) }

	switch {
	case frame.method == http.MethodConnect && frame.status/100 == 2:
		return false
	case frame.noBody:
		return true
	case frame.chunked:
		return walkChunkedBody(io.Discard, br, skip) == nil
	case frame.length > 0:
		return skip(frame.length) == nil
	default:
		return false
	}
}

// skipBody moves n body bytes to the client. Those br holds were relayed as it read
// them; the rest go straight off the backend, so splice(2) can move them.
func skipBody(br *bufio.Reader, dst io.Writer, backend io.Reader, n int64) error {
	buffered := min(int64(br.Buffered()), n)

	_, err := io.CopyN(io.Discard, br, buffered)
	if err != nil {
		return fmt.Errorf("skip buffered HTTP body: %w", err)
	}

	if n > buffered {
		_, err = io.CopyN(dst, backend, n-buffered)
		if err != nil {
			return fmt.Errorf("copy HTTP response body: %w", err)
		}
	}

	return nil
}
