package alerting

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// maxResponseBody bounds what is read of a reply: a hostile server must not
// make an alert hold memory.
const maxResponseBody = 1 << 20

const (
	contentTypeJSON = "application/json"
	userAgent       = "g0efilter"
	maxReason       = 200
	ellipsisMark    = " [...]"
)

var (
	errUnexpectedStatus = errors.New("unexpected HTTP status")
	errResponseTooLarge = errors.New("response body is too large")
)

// statusError is a reply outside 2xx, with its body for the service to read its
// own error from.
type statusError struct {
	status string
	body   []byte
	code   int
}

func (e *statusError) Error() string {
	return errUnexpectedStatus.Error() + " " + e.status
}

func (e *statusError) Unwrap() error {
	return errUnexpectedStatus
}

// reply is a server's answer, its body read and closed. A zero code means none came.
type reply struct {
	header http.Header
	status string
	body   []byte
	code   int
}

func (r reply) ok() bool {
	return r.code >= http.StatusOK && r.code < http.StatusMultipleChoices
}

func do(client *http.Client, req *http.Request) (reply, error) {
	res, err := client.Do(req)
	if err != nil {
		return reply{}, redactURLError(err)
	}

	defer func() { _ = res.Body.Close() }()

	got := reply{header: res.Header, status: res.Status, code: res.StatusCode}

	got.body, err = io.ReadAll(io.LimitReader(res.Body, maxResponseBody+1))
	if err != nil {
		return got, fmt.Errorf("read reply: %w", err)
	}

	if len(got.body) > maxResponseBody {
		got.body = got.body[:maxResponseBody]

		return got, errResponseTooLarge
	}

	return got, nil
}

// doJSON calls a JSON API as shoutrrr's client did: a 2xx reply must decode into
// decoded, and any other status is a statusError.
func doJSON(client *http.Client, req *http.Request, decoded any) error {
	got, err := do(client, req)
	if got.code != 0 && !got.ok() {
		return &statusError{status: got.status, body: got.body, code: got.code}
	}

	if err != nil {
		return err
	}

	err = unmarshalJSON(got.body, decoded)
	if err != nil {
		return fmt.Errorf("decode reply: %w", err)
	}

	return nil
}

func errorReply(err error, decoded any) bool {
	var status *statusError
	if !errors.As(err, &status) || status.code < http.StatusBadRequest {
		return false
	}

	return unmarshalJSON(status.body, decoded) == nil
}

// redactURLError drops the request URL from a client error: telegram, discord
// and gotify carry their token in it.
func redactURLError(err error) error {
	if urlErr, ok := errors.AsType[*url.Error](err); ok {
		return fmt.Errorf("%s request: %w", urlErr.Op, urlErr.Err)
	}

	return err
}

// marshalJSON matches shoutrrr's encoding byte for byte: sorted map keys, nil
// slices as [], invalid UTF-8 replaced rather than refused, and no HTML escaping.
func marshalJSON(value any) ([]byte, error) {
	data, err := json.Marshal(value, json.Deterministic(true), jsontext.AllowInvalidUTF8(true))
	if err != nil {
		return nil, fmt.Errorf("encode JSON: %w", err)
	}

	return data, nil
}

func unmarshalJSON(data []byte, value any) error {
	err := json.Unmarshal(data, value, jsontext.AllowInvalidUTF8(true))
	if err != nil {
		return fmt.Errorf("decode JSON: %w", err)
	}

	return nil
}

// ellipsis cuts text to at most maxLength runes, marking the cut as shoutrrr did.
func ellipsis(text string, maxLength int) string {
	runes := []rune(text)
	if len(runes) <= maxLength {
		return text
	}

	if maxLength <= len(ellipsisMark) {
		return string(runes[:max(maxLength, 0)])
	}

	return string(runes[:maxLength-len(ellipsisMark)]) + ellipsisMark
}
