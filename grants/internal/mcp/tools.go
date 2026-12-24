package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/wire"
)

const (
	toolRequest = "request_egress"
	toolStatus  = "egress_request_status"
	toolList    = "list_egress_grants"
)

// Tool schemas are JSON Schema documents, kept as JSON so they read as the spec does.
const (
	requestSchema = `{
  "type": "object",
  "properties": {
    "host": {"type": "string", "description": "Exact host name, such as api.example.com"},
    "port": {"type": "integer", "minimum": 1, "maximum": 65535, "default": 443},
    "protocol": {"type": "string", "enum": ["tcp", "udp"], "default": "tcp"},
    "minutes": {
      "type": "integer", "minimum": 1,
      "description": "How long the task needs it; the approver may allow less"
    },
    "reason": {"type": "string", "maxLength": 500, "description": "Why the task needs this host, for the approver"}
  },
  "required": ["host", "reason"],
  "additionalProperties": false
}`

	statusInputSchema = `{
  "type": "object",
  "properties": {"id": {"type": "string"}},
  "required": ["id"],
  "additionalProperties": false
}`

	listInputSchema = `{"type": "object", "properties": {}, "additionalProperties": false}`

	statusOutputSchema = `{
  "type": "object",
  "properties": {
    "id": {"type": "string"},
    "status": {"type": "string", "enum": ["pending", "approved", "denied", "expired", "revoked"]},
    "host": {"type": "string"},
    "port": {"type": "integer"},
    "protocol": {"type": "string"},
    "expires": {"type": "string", "format": "date-time"},
    "inForce": {"type": "boolean"},
    "message": {"type": "string"}
  },
  "required": ["id", "status", "host", "port", "protocol", "inForce"]
}`
)

// annotations are hints for the client, not guarantees it may rely on.
type annotations struct {
	ReadOnly    bool  `json:"readOnlyHint"`
	Destructive *bool `json:"destructiveHint,omitempty"`
	Idempotent  *bool `json:"idempotentHint,omitempty"`
	OpenWorld   bool  `json:"openWorldHint"`
}

type tool struct {
	Name         string          `json:"name"`
	Title        string          `json:"title"`
	Description  string          `json:"description"`
	InputSchema  json.RawMessage `json:"inputSchema"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Annotations  annotations     `json:"annotations"`
}

// statusOutput is a request's structured result.
type statusOutput struct {
	ID       string `json:"id"`
	Status   string `json:"status"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Expires  string `json:"expires,omitempty"`
	InForce  bool   `json:"inForce"`
	Message  string `json:"message,omitempty"`
}

func (s *Server) tools() []tool {
	no, yes := false, true

	request := tool{
		Name:  toolRequest,
		Title: "Request egress access",
		Description: "Ask a person to allow this workload to reach one host for a few minutes. Call it before " +
			"connecting to a host the egress filter does not already allow. The call waits for the decision and " +
			"returns whether the grant is in force and when it lapses. Name exactly one host: no wildcards, " +
			"patterns or IP addresses.",
		InputSchema: json.RawMessage(requestSchema),
		Annotations: annotations{Destructive: &no, Idempotent: &yes, OpenWorld: true},
	}

	status := tool{
		Name:        toolStatus,
		Title:       "Check an egress request",
		Description: "Keep waiting on a request that request_egress returned still pending, and report its outcome.",
		InputSchema: json.RawMessage(statusInputSchema),
		Annotations: annotations{ReadOnly: true, OpenWorld: true},
	}

	list := tool{
		Name:        toolList,
		Title:       "List egress grants",
		Description: "List the temporary grants in force for this workload and when each lapses.",
		InputSchema: json.RawMessage(listInputSchema),
		Annotations: annotations{ReadOnly: true},
	}

	if s.structured() {
		request.OutputSchema = json.RawMessage(statusOutputSchema)
		status.OutputSchema = json.RawMessage(statusOutputSchema)
	}

	return []tool{request, status, list}
}

func decodeArgs(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	err := dec.Decode(v)
	if err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}

	return nil
}

func (s *Server) requestEgress(ctx context.Context, raw json.RawMessage) (any, *rpcError) {
	var args wire.Request

	err := decodeArgs(raw, &args)
	if err != nil || args.Workload != "" {
		return nil, &rpcError{codeInvalidParams, "arguments must be host, port, protocol, minutes and reason"}
	}

	st, err := s.relay.Request(ctx, args)
	if err != nil {
		return s.failure(err), nil
	}

	st, err = s.relay.Await(ctx, st.ID, s.wait)
	if err != nil {
		return s.failure(err), nil
	}

	return s.result(describe(st), outputOf(st), false), nil
}

func (s *Server) requestStatus(ctx context.Context, raw json.RawMessage) (any, *rpcError) {
	var args struct {
		ID string `json:"id"`
	}

	err := decodeArgs(raw, &args)
	if err != nil || args.ID == "" {
		return nil, &rpcError{codeInvalidParams, "arguments must be an id"}
	}

	st, err := s.relay.Await(ctx, args.ID, s.wait)
	if err != nil {
		return s.failure(err), nil
	}

	return s.result(describe(st), outputOf(st), false), nil
}

func (s *Server) listGrants(ctx context.Context) (any, *rpcError) {
	list, err := s.relay.Grants(ctx)
	if err != nil {
		return s.failure(err), nil
	}

	if len(list.Grants) == 0 {
		return s.result("No temporary grants are in force.", wire.GrantList{Grants: []wire.Grant{}}, false), nil
	}

	var b bytes.Buffer

	for _, g := range list.Grants {
		fmt.Fprintf(&b, "%s/%s:%d until %s\n", g.Protocol, g.Host, g.Port, g.Expires.UTC().Format(time.RFC3339))
	}

	return s.result(b.String(), list, false), nil
}

func outputOf(st wire.RequestStatus) statusOutput {
	out := statusOutput{
		ID: st.ID, Status: st.Status, Host: st.Host, Port: st.Port, Protocol: st.Protocol,
		InForce: st.InForce, Message: st.Message,
	}

	if st.Expires != nil {
		out.Expires = st.Expires.UTC().Format(time.RFC3339)
	}

	return out
}

func describeApproved(st wire.RequestStatus, dest string) string {
	switch {
	case st.InForce && st.Expires != nil:
		return fmt.Sprintf("Approved: %s is allowed until %s. Connect now; it lapses on its own.",
			dest, st.Expires.UTC().Format(time.RFC3339))
	case st.InForce:
		return "Approved: " + dest + " is allowed. Connect now; it lapses on its own."
	case st.Lapsed(time.Now()):
		return fmt.Sprintf("The grant for %s lapsed at %s. Ask again only if the task still needs it.",
			dest, st.Expires.UTC().Format(time.RFC3339))
	default:
		return fmt.Sprintf("Approved, but the filter has not applied it yet. Call %s with id %s shortly.",
			toolStatus, st.ID)
	}
}

// describe tells the agent what to do next in plain words.
func describe(st wire.RequestStatus) string {
	dest := fmt.Sprintf("%s/%s:%d", st.Protocol, st.Host, st.Port)

	switch st.Status {
	case wire.StatusApproved:
		return describeApproved(st, dest)
	case wire.StatusDenied:
		msg := "Denied: do not try to reach " + dest + " another way."
		if st.Message != "" {
			msg += " The approver said: " + st.Message
		}

		return msg
	case wire.StatusExpired:
		return "Nobody answered in time, so the request expired. Ask again only if the task still needs " + dest + "."
	case wire.StatusRevoked:
		return "The grant for " + dest + " was revoked."
	default:
		return fmt.Sprintf("Still waiting for a person to decide on %s. Call %s with id %s to keep waiting.",
			dest, toolStatus, st.ID)
	}
}
