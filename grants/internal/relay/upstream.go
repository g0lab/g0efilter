package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/keys"
	"github.com/g0lab/g0efilter/grants/internal/wire"
)

const (
	maxUpstreamBody = 1 << 20
	requestTimeout  = 15 * time.Second
	healthTimeout   = 2 * time.Second
)

var (
	errUpstream       = errors.New("approval service")
	errFilterNotReady = errors.New("g0efilter is not ready")
)

// upstreamError keeps the approval service's status and message for the workload.
type upstreamError struct {
	code int
	msg  string
}

func (e *upstreamError) Error() string {
	return fmt.Sprintf("approval service answered %d: %s", e.code, e.msg)
}

// token is re-read on every call: platforms rotate projected tokens in place.
func (r *Relay) token() (string, error) {
	data, err := os.ReadFile(r.cfg.TokenFile)
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}

	return strings.TrimSpace(string(data)), nil
}

func (r *Relay) call(ctx context.Context, method, path string, body any, wait time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, wait+requestTimeout)
	defer cancel()

	req, err := r.newRequest(ctx, method, path, body)
	if err != nil {
		return nil, err
	}

	resp, err := r.client.Do(req) //nolint:gosec // the operator's approval service URL and a fixed path
	if err != nil {
		return nil, fmt.Errorf("%w unreachable: %w", errUpstream, err)
	}

	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBody))
	if err != nil {
		return nil, fmt.Errorf("%w: read answer: %w", errUpstream, err)
	}

	if resp.StatusCode/100 != 2 {
		var e wire.Error

		msg := resp.Status
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			msg = e.Error
		}

		return nil, &upstreamError{code: resp.StatusCode, msg: msg}
	}

	return data, nil
}

// newRequest builds an authenticated request to the approval service; the base
// URL is the operator's configuration, never the workload's.
func (r *Relay) newRequest(ctx context.Context, method, path string, body any) (*http.Request, error) {
	token, err := r.token()
	if err != nil {
		return nil, err
	}

	var reader io.Reader

	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}

		reader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, r.issuer+path, reader) //nolint:gosec // see newRequest
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUpstream, err)
	}

	req.Header.Set("Authorization", "Bearer "+token)

	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	return req, nil
}

func (r *Relay) fetchGrantSet(ctx context.Context, after string) (wire.GrantSet, error) {
	path := "/v1/workloads/" + url.PathEscape(r.cfg.Workload) + "/grantset"

	nonce := rand.Text()
	wait := time.Duration(0)
	path += "?nonce=" + nonce

	if after != "" {
		path += "&after=" + url.QueryEscape(after) + "&wait=" + strconv.Itoa(int(syncWait.Seconds()))
		wait = syncWait
	}

	data, err := r.call(ctx, http.MethodGet, path, nil, wait)
	if err != nil {
		return wire.GrantSet{}, err
	}

	set, err := keys.VerifyGrantSet(strings.TrimSpace(string(data)), r.trusted, r.issuer, r.cfg.Workload, nonce, r.now())
	if err != nil {
		return wire.GrantSet{}, fmt.Errorf("%w: %w", errUpstream, err)
	}

	return set, nil
}

func (r *Relay) submit(ctx context.Context, req wire.Request) (wire.RequestStatus, error) {
	req.Workload = r.cfg.Workload

	data, err := r.call(ctx, http.MethodPost, "/v1/requests", req, 0)
	if err != nil {
		return wire.RequestStatus{}, err
	}

	return decodeStatus(data)
}

func (r *Relay) status(ctx context.Context, id string, wait time.Duration) (wire.RequestStatus, error) {
	path := "/v1/requests/" + url.PathEscape(id)
	if wait > 0 {
		path += "?wait=" + strconv.Itoa(int(wait.Seconds()))
	}

	data, err := r.call(ctx, http.MethodGet, path, nil, wait)
	if err != nil {
		return wire.RequestStatus{}, err
	}

	return decodeStatus(data)
}

func decodeStatus(data []byte) (wire.RequestStatus, error) {
	var st wire.RequestStatus

	err := json.Unmarshal(data, &st)
	if err != nil {
		return st, fmt.Errorf("%w: decode status: %w", errUpstream, err)
	}

	return st, nil
}

// readFilterGrantsHash reads the grants hash a ready g0efilter reports on its
// health socket file, in a directory only g0efilter and the relay mount.
func readFilterGrantsHash(ctx context.Context, socket string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()

	var d net.Dialer

	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return "", fmt.Errorf("dial filter health: %w", err)
	}

	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(healthTimeout))

	var snapshot struct {
		GrantsHash string `json:"grantsHash"`
		Ready      bool   `json:"ready"`
		Reason     string `json:"reason"`
	}

	err = json.NewDecoder(io.LimitReader(conn, maxUpstreamBody)).Decode(&snapshot)
	if err != nil {
		return "", fmt.Errorf("read filter health: %w", err)
	}

	if !snapshot.Ready {
		return "", fmt.Errorf("%w: %s", errFilterNotReady, snapshot.Reason)
	}

	return snapshot.GrantsHash, nil
}
