// Package mcp serves the grant request tools to an agent over the Model Context
// Protocol's stdio transport: newline-delimited JSON-RPC 2.0, protocol messages
// only on stdout.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/client"
	"github.com/g0lab/g0efilter/grants/internal/wire"
)

// Protocol versions this server speaks, newest first.
//
//nolint:gochecknoglobals // fixed list
var protocolVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

const (
	// structuredSince is the first version with structured tool output.
	structuredSince = "2025-06-18"
	jsonrpcVersion  = "2.0"
	maxLine         = 1 << 20
	maxQueued       = 64

	methodCall      = "tools/call"
	methodCancelled = "notifications/cancelled" //nolint:misspell // MCP's name

	instructions = "This workload's internet access is filtered. Before connecting to a host that is not " +
		"already allowed, call request_egress with the exact host and why the task needs it. A person decides; " +
		"once the result says the grant is in force, connect before it lapses."
)

// JSON-RPC 2.0 error codes.
const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeBusy           = -32000 // the first of the range left to servers
)

//nolint:gochecknoglobals // a fixed reply
var nullID = json.RawMessage("null")

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type implementation struct {
	Name    string `json:"name"`
	Title   string `json:"title"`
	Version string `json:"version"`
}

type initializeResult struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities"`
	ServerInfo      implementation `json:"serverInfo"`
	Instructions    string         `json:"instructions"`
}

type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolResult struct {
	Content           []textContent `json:"content"`
	IsError           bool          `json:"isError"`
	StructuredContent any           `json:"structuredContent,omitempty"`
}

// relayAPI is what the tools need from a relay.
type relayAPI interface {
	Request(ctx context.Context, r wire.Request) (wire.RequestStatus, error)
	Await(ctx context.Context, id string, total time.Duration) (wire.RequestStatus, error)
	Grants(ctx context.Context) (wire.GrantList, error)
}

// Server is one MCP session over a reader and writer.
type Server struct {
	relay   relayAPI
	wait    time.Duration
	version string
	log     *slog.Logger

	mu          sync.Mutex
	negotiated  string
	initialized bool
	// calls holds what ends each tool call queued or running, by request ID.
	calls map[string]context.CancelFunc
}

// New serves tools backed by relay, waiting up to wait for each decision.
func New(relay relayAPI, wait time.Duration, version string, lg *slog.Logger) *Server {
	return &Server{relay: relay, wait: wait, version: version, log: lg, calls: map[string]context.CancelFunc{}}
}

// Serve reads messages until in ends or ctx is done. Tool calls run one at a time,
// in order: each is a person's decision, not worth racing. Everything else is
// answered at once, so a client can still ping, or cancel a call, while one waits.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()

	w := &replyWriter{enc: json.NewEncoder(out)}
	lines, read := make(chan []byte), make(chan error, 1)
	calls, answered := make(chan func() any, maxQueued), make(chan error, 1)

	// A read cannot be interrupted, so this may outlive Serve, until in closes.
	go func() {
		read <- readLines(ctx, in, lines)

		close(lines)
	}()
	go func() { answered <- answerCalls(ctx, calls, w) }()

	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-answered:
			return err
		case line, open := <-lines:
			if !open {
				close(calls)

				return finish(ctx, answered, read)
			}

			err := s.handleLine(ctx, line, calls, w)
			if err != nil {
				return err
			}
		}
	}
}

// finish lets the calls already read be answered once the input has ended.
func finish(ctx context.Context, answered, read <-chan error) error {
	select {
	case <-ctx.Done():
		return nil
	case err := <-answered:
		if err != nil {
			return err
		}

		return <-read
	}
}

func readLines(ctx context.Context, in io.Reader, lines chan<- []byte) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64<<10), maxLine)

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}

		select {
		case <-ctx.Done():
			return nil
		case lines <- bytes.Clone(line):
		}
	}

	err := scanner.Err()
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}

	return nil
}

// answerCalls runs queued calls in order until calls closes, ctx ends or a write fails.
func answerCalls(ctx context.Context, calls <-chan func() any, w *replyWriter) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case call, open := <-calls:
			if !open {
				return nil
			}

			err := w.write(call())
			if err != nil {
				return err
			}
		}
	}
}

// replyWriter writes one whole reply at a time; nil means none is due.
type replyWriter struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func (w *replyWriter) write(reply any) error {
	if reply == nil {
		return nil
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	err := w.enc.Encode(reply)
	if err != nil {
		return fmt.Errorf("write reply: %w", err)
	}

	return nil
}

// handleLine answers a message, or queues it if it is a tool call or a batch,
// which may hold one.
func (s *Server) handleLine(ctx context.Context, line []byte, calls chan<- func() any, w *replyWriter) error {
	var msg message

	// A malformed message leaves msg empty and is answered as one.
	if line[0] != '[' && json.Unmarshal(line, &msg) == nil && msg.Method == methodCancelled {
		s.cancel(msg.Params)

		return nil
	}

	if line[0] != '[' && (msg.Method != methodCall || len(msg.ID) == 0) {
		return w.write(s.answer(ctx, line))
	}

	ctx, done, fresh := s.cancelable(ctx, msg.ID)
	if !fresh {
		return w.write(refusal(msg.ID, codeInvalidRequest, "a call with this id is still waiting"))
	}

	// Never waits for room: this loop also reads the cancellation that would make some.
	select {
	case calls <- s.queued(ctx, done, line):
		return nil
	default:
		done()

		return w.write(refusal(msg.ID, codeBusy, "too many calls are waiting; try again once one is answered"))
	}
}

// refusal answers a call that never runs. A batch, which has no id, gets null.
func refusal(id json.RawMessage, code int, why string) response {
	if len(id) == 0 {
		id = nullID
	}

	return response{JSONRPC: jsonrpcVersion, ID: id, Error: &rpcError{code, why}}
}

// queued answers line when its turn comes. A client has stopped listening for a
// call it canceled, so that yields no reply.
func (s *Server) queued(ctx context.Context, done func(), line []byte) func() any {
	return func() any {
		defer done()

		if ctx.Err() != nil {
			return nil
		}

		reply := s.answer(ctx, line)
		if ctx.Err() != nil {
			return nil
		}

		return reply
	}
}

// cancelable returns the context of the call named id, which cancel ends, or false
// while an earlier call of that name is unanswered.
func (s *Server) cancelable(ctx context.Context, id json.RawMessage) (context.Context, func(), bool) {
	ctx, stop := context.WithCancel(ctx)
	if len(id) == 0 {
		return ctx, stop, true
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, taken := s.calls[string(id)]; taken {
		stop()

		return ctx, stop, false
	}

	s.calls[string(id)] = stop

	return ctx, func() {
		stop()

		s.mu.Lock()
		defer s.mu.Unlock()

		delete(s.calls, string(id))
	}, true
}

func (s *Server) cancel(params json.RawMessage) {
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}

	if json.Unmarshal(params, &p) != nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if stop, ok := s.calls[string(p.RequestID)]; ok {
		stop()
	}
}

// answer handles one message or batch; nil means no reply is due.
func (s *Server) answer(ctx context.Context, line []byte) any {
	if line[0] != '[' {
		reply := s.handleOne(ctx, line)
		if reply == nil {
			return nil
		}

		return reply
	}

	var batch []json.RawMessage

	err := json.Unmarshal(line, &batch)
	if err != nil || len(batch) == 0 {
		return response{JSONRPC: jsonrpcVersion, ID: nullID, Error: &rpcError{codeParse, "parse error"}}
	}

	var replies []any

	for _, raw := range batch {
		if r := s.handleOne(ctx, raw); r != nil {
			replies = append(replies, r)
		}
	}

	if len(replies) == 0 {
		return nil
	}

	return replies
}

func (s *Server) handleOne(ctx context.Context, raw []byte) *response {
	var msg message

	err := json.Unmarshal(raw, &msg)
	if err != nil {
		return &response{JSONRPC: jsonrpcVersion, ID: nullID, Error: &rpcError{codeParse, "parse error"}}
	}

	// A notification or a response to us: nothing is owed.
	if len(msg.ID) == 0 || msg.Method == "" {
		return nil
	}

	if msg.JSONRPC != jsonrpcVersion {
		return &response{JSONRPC: jsonrpcVersion, ID: msg.ID, Error: &rpcError{codeInvalidRequest, "jsonrpc must be 2.0"}}
	}

	result, rerr := s.dispatch(ctx, msg)

	return &response{JSONRPC: jsonrpcVersion, ID: msg.ID, Result: result, Error: rerr}
}

func (s *Server) dispatch(ctx context.Context, msg message) (any, *rpcError) {
	switch msg.Method {
	case "initialize":
		return s.initialize(msg.Params)
	case "ping":
		return struct{}{}, nil
	}

	s.mu.Lock()
	ready := s.initialized
	s.mu.Unlock()

	if !ready {
		return nil, &rpcError{codeInvalidRequest, "initialize first"}
	}

	switch msg.Method {
	case "tools/list":
		return map[string]any{"tools": s.tools()}, nil
	case methodCall:
		return s.call(ctx, msg.Params)
	default:
		return nil, &rpcError{codeMethodNotFound, "method not found: " + msg.Method}
	}
}

func (s *Server) initialize(params json.RawMessage) (any, *rpcError) {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}

	err := json.Unmarshal(params, &p)
	if err != nil {
		return nil, &rpcError{codeInvalidParams, "invalid initialize params"}
	}

	version := protocolVersions[0]
	if slices.Contains(protocolVersions, p.ProtocolVersion) {
		version = p.ProtocolVersion
	}

	s.mu.Lock()
	s.negotiated, s.initialized = version, true
	s.mu.Unlock()

	return initializeResult{
		ProtocolVersion: version,
		Capabilities:    map[string]any{"tools": map[string]bool{"listChanged": false}},
		ServerInfo:      implementation{Name: "g0efilter-grants", Title: "g0efilter egress grants", Version: s.version},
		Instructions:    instructions,
	}, nil
}

func (s *Server) structured() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.negotiated >= structuredSince
}

func (s *Server) call(ctx context.Context, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}

	err := json.Unmarshal(params, &p)
	if err != nil {
		return nil, &rpcError{codeInvalidParams, "invalid tools/call params"}
	}

	if len(p.Arguments) == 0 {
		p.Arguments = json.RawMessage("{}")
	}

	switch p.Name {
	case toolRequest:
		return s.requestEgress(ctx, p.Arguments)
	case toolStatus:
		return s.requestStatus(ctx, p.Arguments)
	case toolList:
		return s.listGrants(ctx)
	default:
		return nil, &rpcError{codeInvalidParams, "unknown tool: " + p.Name}
	}
}

// result is a CallToolResult; structuredContent goes only to clients that
// negotiated a version defining it.
func (s *Server) result(text string, structured any, isError bool) toolResult {
	r := toolResult{Content: []textContent{{Type: "text", Text: text}}, IsError: isError}
	if structured != nil && s.structured() {
		r.StructuredContent = structured
	}

	return r
}

func (s *Server) failure(err error) toolResult {
	if api, ok := errors.AsType[*client.APIError](err); ok {
		return s.result("The request was refused: "+api.Message, nil, true)
	}

	s.log.Warn("mcp.relay_failed", "err", err)

	return s.result("The grant relay could not be reached: "+err.Error(), nil, true)
}
