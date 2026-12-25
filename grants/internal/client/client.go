// Package client talks to a relay's local API, for the MCP server and the CLI.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/wire"
)

// DefaultRelay is the relay's default local address.
const DefaultRelay = "http://127.0.0.1:65200"

const (
	maxBody    = 1 << 20
	chunkWait  = 55 * time.Second
	callBuffer = 30 * time.Second
)

var errAddress = errors.New("relay address must be http://host:port or unix:/path")

// APIError is an error the relay answered with.
type APIError struct {
	Code    int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("relay answered %d: %s", e.Code, e.Message)
}

// Client is a relay's local API.
type Client struct {
	base string
	http *http.Client
}

// New addresses a relay at http://host:port or unix:/path.
func New(addr string) (*Client, error) {
	if path, ok := strings.CutPrefix(addr, "unix:"); ok {
		transport := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer

				return d.DialContext(ctx, "unix", path)
			},
		}

		return &Client{base: "http://relay", http: &http.Client{Transport: transport, CheckRedirect: noRedirect}}, nil
	}

	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return nil, fmt.Errorf("%w: %q", errAddress, addr)
	}

	return &Client{base: strings.TrimSuffix(addr, "/"), http: &http.Client{CheckRedirect: noRedirect}}, nil
}

// noRedirect hands back a redirect as the answer: a relay never sends one, and a
// request says where a workload wants to go.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Request asks for a destination.
func (c *Client) Request(ctx context.Context, r wire.Request) (wire.RequestStatus, error) {
	var st wire.RequestStatus

	err := c.do(ctx, http.MethodPost, "/v1/requests", r, callBuffer, &st)

	return st, err
}

// Status reports a request, waiting up to wait for it to be decided and applied.
func (c *Client) Status(ctx context.Context, id string, wait time.Duration) (wire.RequestStatus, error) {
	var st wire.RequestStatus

	path := "/v1/requests/" + url.PathEscape(id)
	if wait > 0 {
		path += "?wait=" + strconv.Itoa(int(wait.Seconds()))
	}

	err := c.do(ctx, http.MethodGet, path, nil, wait+callBuffer, &st)

	return st, err
}

// Grants lists the grants in force.
func (c *Client) Grants(ctx context.Context) (wire.GrantList, error) {
	var list wire.GrantList

	err := c.do(ctx, http.MethodGet, "/v1/grants", nil, callBuffer, &list)

	return list, err
}

// Settled reports whether a status is final for a caller: decided and, if
// approved, in force or already lapsed.
func Settled(st wire.RequestStatus) bool {
	return st.Terminal() && (st.Status != wire.StatusApproved || st.InForce || st.Lapsed(time.Now()))
}

// Await waits up to total for a request to settle, returning its last status.
func (c *Client) Await(ctx context.Context, id string, total time.Duration) (wire.RequestStatus, error) {
	deadline := time.Now().Add(total)

	for {
		chunk := min(time.Until(deadline), chunkWait).Truncate(time.Second)

		st, err := c.Status(ctx, id, max(chunk, 0))
		if err != nil || Settled(st) || time.Until(deadline) < time.Second {
			return st, err
		}
	}
}

func newRequest(ctx context.Context, method, url string, body any) (*http.Request, error) {
	var reader io.Reader

	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode: %w", err)
		}

		reader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return nil, fmt.Errorf("relay request: %w", err)
	}

	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	return req, nil
}

func (c *Client) do(ctx context.Context, method, path string, body any, timeout time.Duration, out any) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := newRequest(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("relay unreachable: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return fmt.Errorf("read relay answer: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e wire.Error
		if json.Unmarshal(data, &e) != nil || e.Error == "" {
			e.Error = resp.Status
		}

		return &APIError{Code: resp.StatusCode, Message: e.Error}
	}

	err = json.Unmarshal(data, out)
	if err != nil {
		return fmt.Errorf("decode relay answer: %w", err)
	}

	return nil
}
