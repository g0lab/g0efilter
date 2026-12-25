package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/client"
	"github.com/g0lab/g0efilter/grants/internal/mcp"
	"github.com/g0lab/g0efilter/grants/internal/wire"
)

type fakeRelay struct {
	asked   []wire.Request
	outcome wire.RequestStatus
	err     error
}

func (f *fakeRelay) Request(_ context.Context, r wire.Request) (wire.RequestStatus, error) {
	f.asked = append(f.asked, r)
	if f.err != nil {
		return wire.RequestStatus{}, f.err
	}

	return wire.RequestStatus{ID: "r1", Status: wire.StatusPending, Host: r.Host, Port: 443, Protocol: "tcp"}, nil
}

func (f *fakeRelay) Await(context.Context, string, time.Duration) (wire.RequestStatus, error) {
	return f.outcome, f.err
}

func (f *fakeRelay) Grants(context.Context) (wire.GrantList, error) {
	grant := wire.Grant{
		Host: "api.example.com", Port: 443, Protocol: "tcp", Expires: time.Date(2026, 12, 1, 6, 5, 0, 0, time.UTC),
	}

	return wire.GrantList{Grants: []wire.Grant{grant}}, f.err
}

// session sends lines to a fresh server and returns each reply decoded.
func session(t *testing.T, relay *fakeRelay, lines ...string) []map[string]any {
	t.Helper()

	var out bytes.Buffer

	srv := mcp.New(relay, time.Second, "test", slog.New(slog.DiscardHandler))

	err := srv.Serve(t.Context(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out)
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}

	var replies []map[string]any

	for line := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "[") {
			var batch []map[string]any

			err := json.Unmarshal([]byte(line), &batch)
			if err != nil {
				t.Fatalf("stdout line is not a JSON-RPC batch: %q", line)
			}

			replies = append(replies, map[string]any{"batch": batch})

			continue
		}

		var reply map[string]any

		err := json.Unmarshal([]byte(line), &reply)
		if err != nil {
			t.Fatalf("stdout line is not one JSON-RPC message: %q", line)
		}

		replies = append(replies, reply)
	}

	return replies
}

func initialize(version string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + version +
		`","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`
}

const initialized = `{"jsonrpc":"2.0","method":"notifications/initialized"}`

func result(t *testing.T, reply map[string]any) map[string]any {
	t.Helper()

	r, ok := reply["result"].(map[string]any)
	if !ok {
		t.Fatalf("reply has no result: %v", reply)
	}

	return r
}

func TestTheServerNegotiatesAVersionItSpeaks(t *testing.T) {
	t.Parallel()

	for asked, want := range map[string]string{
		"2025-06-18": "2025-06-18",
		"2024-11-05": "2024-11-05",
		"1999-01-01": "2025-11-25",
	} {
		replies := session(t, &fakeRelay{}, initialize(asked))

		r := result(t, replies[0])
		if r["protocolVersion"] != want {
			t.Errorf("asked %s, got %v, want %s", asked, r["protocolVersion"], want)
		}

		if _, ok := r["capabilities"].(map[string]any)["tools"]; !ok {
			t.Errorf("capabilities = %v, want tools", r["capabilities"])
		}
	}
}

func TestToolsAreRefusedBeforeInitialisation(t *testing.T) {
	t.Parallel()

	replies := session(t, &fakeRelay{}, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if replies[0]["error"] == nil {
		t.Errorf("tools/list before initialize = %v, want an error", replies[0])
	}
}

func TestStructuredOutputIsOfferedOnlyToClientsThatDefineIt(t *testing.T) {
	t.Parallel()

	list := `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`

	for version, want := range map[string]bool{"2025-06-18": true, "2025-03-26": false} {
		replies := session(t, &fakeRelay{}, initialize(version), initialized, list)

		tools, _ := result(t, replies[1])["tools"].([]any)
		if len(tools) != 3 {
			t.Fatalf("%s: %d tools, want 3", version, len(tools))
		}

		request, _ := tools[0].(map[string]any)
		if _, has := request["outputSchema"]; has != want {
			t.Errorf("%s: outputSchema present = %v, want %v", version, has, want)
		}

		schema, _ := request["inputSchema"].(map[string]any)
		if schema["additionalProperties"] != false {
			t.Errorf("request_egress input schema allows extra properties: %v", schema)
		}
	}
}

// textOf is the first text content of a tool result.
func textOf(result map[string]any) string {
	content, _ := result["content"].([]any)
	if len(content) == 0 {
		return ""
	}

	item, _ := content[0].(map[string]any)
	text, _ := item["text"].(string)

	return text
}

func callRequest(args string) string {
	return `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"request_egress","arguments":` + args + `}}`
}

//nolint:funlen // one table of outcomes
func TestARequestReportsTheDecisionInWordsAndStructure(t *testing.T) {
	t.Parallel()

	expires := time.Date(2026, 12, 1, 6, 5, 0, 0, time.UTC)
	cases := map[string]struct {
		outcome wire.RequestStatus
		want    string
	}{
		"approved and in force": {
			outcome: wire.RequestStatus{
				ID: "r1", Status: wire.StatusApproved, InForce: true, Expires: &expires,
				Host: "api.example.com", Port: 443, Protocol: "tcp",
			},
			want: "allowed until 2026-12-01T06:05:00Z",
		},
		// The relay's reply is another process's data: a missing field must not crash the server.
		"approved and in force with no expiry": {
			outcome: wire.RequestStatus{
				ID: "r1", Status: wire.StatusApproved, InForce: true, Host: "api.example.com", Port: 443, Protocol: "tcp",
			},
			want: "is allowed. Connect now",
		},
		"denied": {
			outcome: wire.RequestStatus{
				ID: "r1", Status: wire.StatusDenied, Message: "use the mirror",
				Host: "api.example.com", Port: 443, Protocol: "tcp",
			},
			want: "do not try",
		},
		"approved but lapsed": {
			outcome: wire.RequestStatus{
				ID: "r1", Status: wire.StatusApproved, Expires: &expires, Host: "api.example.com", Port: 443, Protocol: "tcp",
			},
			want: "lapsed at 2026-12-01T06:05:00Z",
		},
		"still pending": {
			outcome: wire.RequestStatus{
				ID: "r1", Status: wire.StatusPending, Host: "api.example.com", Port: 443, Protocol: "tcp",
			},
			want: "egress_request_status with id r1",
		},
	}

	for name, tc := range cases {
		relay := &fakeRelay{outcome: tc.outcome}
		replies := session(t, relay, initialize("2025-06-18"), initialized,
			callRequest(`{"host":"api.example.com","reason":"release notes"}`))

		r := result(t, replies[1])
		text := textOf(r)

		if !strings.Contains(text, tc.want) || r["isError"] != false {
			t.Errorf("%s: text = %q (isError %v), want it to mention %q", name, text, r["isError"], tc.want)
		}

		structured, _ := r["structuredContent"].(map[string]any)
		if structured["status"] != tc.outcome.Status {
			t.Errorf("%s: structuredContent = %v", name, structured)
		}

		if len(relay.asked) != 1 || relay.asked[0].Host != "api.example.com" || relay.asked[0].Reason != "release notes" {
			t.Errorf("%s: relay asked %+v", name, relay.asked)
		}
	}
}

// The workload is the relay's to name; a tool argument must not choose it.
func TestRequestArgumentsAreCheckedStrictly(t *testing.T) {
	t.Parallel()

	for name, args := range map[string]string{
		"a workload":       `{"host":"api.example.com","reason":"x","workload":"other"}`,
		"an unknown field": `{"host":"api.example.com","reason":"x","allow":"*"}`,
		"not an object":    `"api.example.com"`,
	} {
		relay := &fakeRelay{}
		replies := session(t, relay, initialize("2025-06-18"), initialized, callRequest(args))

		errObj, _ := replies[1]["error"].(map[string]any)
		if errObj["code"] != float64(-32602) || len(relay.asked) != 0 {
			t.Errorf("%s: reply = %v, relay asked %d times; want -32602 and no request", name, replies[1], len(relay.asked))
		}
	}
}

func TestARelayFailureIsAToolErrorNotAProtocolError(t *testing.T) {
	t.Parallel()

	relay := &fakeRelay{err: &client.APIError{Code: 400, Message: "tcp/22 is not a port this workload may ask for"}}
	replies := session(t, relay, initialize("2025-06-18"), initialized,
		callRequest(`{"host":"api.example.com","port":22,"reason":"x"}`))

	r := result(t, replies[1])
	if r["isError"] != true || !strings.Contains(textOf(r), "tcp/22") {
		t.Errorf("result = %v, want isError with the relay's reason", r)
	}
}

func TestOnlyRequestsGetReplies(t *testing.T) {
	t.Parallel()

	replies := session(t, &fakeRelay{},
		initialize("2025-06-18"),
		initialized,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9}}`, //nolint:misspell // MCP's name
		`{"jsonrpc":"2.0","id":4,"method":"resources/list"}`,
		`not json`,
		`{"jsonrpc":"2.0","id":5,"method":"ping"}`,
		`[{"jsonrpc":"2.0","id":6,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]`,
	)

	if len(replies) != 5 {
		t.Fatalf("%d replies, want 5 (initialize, unknown method, parse error, ping, batch): %v", len(replies), replies)
	}

	if e, _ := replies[1]["error"].(map[string]any); e["code"] != float64(-32601) {
		t.Errorf("unknown method reply = %v, want -32601", replies[1])
	}

	if e, _ := replies[2]["error"].(map[string]any); e["code"] != float64(-32700) || replies[2]["id"] != nil {
		t.Errorf("parse error reply = %v, want -32700 with a null id", replies[2])
	}

	if batch, _ := replies[4]["batch"].([]map[string]any); len(batch) != 1 || batch[0]["id"] != float64(6) {
		t.Errorf("batch reply = %v, want one reply, to the ping, and none to the notification", replies[4])
	}
}

// waitingRelay leaves every request undecided until its caller gives up.
type waitingRelay struct {
	fakeRelay

	waiting chan struct{}
}

func (w *waitingRelay) Await(ctx context.Context, id string, _ time.Duration) (wire.RequestStatus, error) {
	w.waiting <- struct{}{}

	<-ctx.Done()

	return wire.RequestStatus{ID: id}, context.Cause(ctx) //nolint:wrapcheck // a test double
}

// live is a session whose client keeps stdin open, as a real one does.
type live struct {
	t       *testing.T
	stdin   *io.PipeWriter
	replies chan map[string]any
	served  chan error
	relay   *waitingRelay
}

func startLive(ctx context.Context, t *testing.T) *live {
	t.Helper()

	in, stdin := io.Pipe()
	stdout, out := io.Pipe()
	l := &live{
		t: t, stdin: stdin, replies: make(chan map[string]any, 8), served: make(chan error, 1),
		relay: &waitingRelay{waiting: make(chan struct{}, 8)},
	}

	t.Cleanup(func() { _ = stdin.Close(); _ = stdout.Close() })

	go func() {
		l.served <- mcp.New(l.relay, time.Minute, "test", slog.New(slog.DiscardHandler)).Serve(ctx, in, out)
	}()

	go func() {
		dec := json.NewDecoder(stdout)

		for {
			var reply map[string]any
			if dec.Decode(&reply) != nil {
				return
			}

			l.replies <- reply
		}
	}()

	l.send(initialize("2025-06-18"))
	l.reply()

	return l
}

func (l *live) send(line string) {
	l.t.Helper()

	_, err := io.WriteString(l.stdin, line+"\n")
	if err != nil {
		l.t.Fatal(err)
	}
}

func (l *live) reply() map[string]any {
	l.t.Helper()

	return within(l.t, "a reply", l.replies)
}

//nolint:ireturn // T is whatever the channel carries
func within[T any](t *testing.T, what string, from <-chan T) T {
	t.Helper()

	select {
	case v := <-from:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

func TestAPingIsAnsweredWhileACallWaitsForADecision(t *testing.T) {
	t.Parallel()

	l := startLive(t.Context(), t)
	l.send(callRequest(`{"host":"api.example.com","reason":"x"}`))
	within(t, "the call to wait", l.relay.waiting)

	l.send(`{"jsonrpc":"2.0","id":9,"method":"ping"}`)

	if reply := l.reply(); reply["id"] != float64(9) {
		t.Errorf("reply = %v, want the ping's", reply)
	}
}

// A client drops the reply to a call it canceled, and its next call must not wait
// behind that one.
func TestACancelledCallMakesWayForTheNext(t *testing.T) {
	t.Parallel()

	l := startLive(t.Context(), t)
	l.send(callRequest(`{"host":"api.example.com","reason":"x"}`))
	within(t, "the first call to wait", l.relay.waiting)

	l.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}`) //nolint:misspell // MCP's name
	l.send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_egress_grants"}}`)

	if reply := l.reply(); reply["id"] != float64(4) {
		t.Errorf("reply = %v, want the next call's and none to the canceled one", reply)
	}
}

// The queue holds 64 calls behind the one waiting for its decision.
func TestAFullQueueRefusesTheNextCallAndStillTakesCancellations(t *testing.T) {
	t.Parallel()

	l := startLive(t.Context(), t)
	l.send(callRequest(`{"host":"api.example.com","reason":"x"}`))
	within(t, "the first call to wait", l.relay.waiting)

	list := func(id int) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"list_egress_grants"}}`, id)
	}

	for id := 100; id < 164; id++ {
		l.send(list(id))
	}

	l.send(list(164))

	reply := l.reply()
	if e, _ := reply["error"].(map[string]any); reply["id"] != float64(164) || e["code"] != float64(-32000) {
		t.Fatalf("reply = %v, want the call past the queue refused as busy", reply)
	}

	for _, id := range []int{100, 3} { // one queued, then the one running
		//nolint:misspell // MCP's name
		l.send(fmt.Sprintf(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":%d}}`, id))
	}

	if reply := l.reply(); reply["id"] != float64(101) {
		t.Errorf("reply = %v, want the first call not canceled", reply)
	}
}

func TestACallReusingAWaitingCallsIDIsRefused(t *testing.T) {
	t.Parallel()

	l := startLive(t.Context(), t)
	l.send(callRequest(`{"host":"api.example.com","reason":"x"}`))
	within(t, "the first call to wait", l.relay.waiting)

	l.send(callRequest(`{"host":"other.example.com","reason":"x"}`))

	reply := l.reply()
	if e, _ := reply["error"].(map[string]any); e["code"] != float64(-32600) {
		t.Errorf("reply = %v, want the repeated id refused", reply)
	}
}

func TestTheServerStopsWhenToldWhileItsClientIsSilent(t *testing.T) {
	t.Parallel()

	ctx, stop := context.WithCancel(t.Context())
	defer stop()

	l := startLive(ctx, t)

	stop()

	err := within(t, "the server to stop", l.served)
	if err != nil {
		t.Errorf("Serve = %v, want a clean stop", err)
	}
}
