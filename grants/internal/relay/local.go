package relay

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/target"
	"github.com/g0lab/g0efilter/grants/internal/wire"
)

const (
	unixPrefix     = "unix:"
	maxLocalBody   = 16 << 10
	maxLocalWait   = 60 * time.Second
	idLength       = 32
	localReadLimit = 10 * time.Second
)

var errListen = errors.New("relay listen address")

// validListen allows a loopback TCP address or a Unix socket: the API asks on the
// workload's behalf, so nothing beyond the workload may reach it.
func validListen(addr string) error {
	if path, ok := strings.CutPrefix(addr, unixPrefix); ok {
		if !strings.HasPrefix(path, "/") {
			return fmt.Errorf("%w: unix socket path %q must be absolute", errListen, path)
		}

		return nil
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w %q: %w", errListen, addr, err)
	}

	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() || port == "" {
		return fmt.Errorf("%w %q must be a loopback address and port or unix:/path", errListen, addr)
	}

	return nil
}

func listen(ctx context.Context, addr string) (net.Listener, error) {
	var lc net.ListenConfig

	path, ok := strings.CutPrefix(addr, unixPrefix)
	if !ok {
		ln, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errListen, err)
		}

		return ln, nil
	}

	st, err := os.Lstat(path)
	if err == nil {
		if st.Mode()&fs.ModeSocket == 0 {
			return nil, fmt.Errorf("%w: %s exists and is not a socket", errListen, path)
		}

		_ = os.Remove(path)
	}

	ln, err := lc.Listen(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errListen, err)
	}

	// Anyone who can reach the socket's directory may ask; asking grants nothing.
	err = os.Chmod(path, 0o666) //nolint:gosec // see above
	if err != nil {
		_ = ln.Close()

		return nil, fmt.Errorf("%w: %w", errListen, err)
	}

	return ln, nil
}

func newLocalServer(r *Relay) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/requests", r.handleRequest)
	mux.HandleFunc("GET /v1/requests/{id}", r.handleStatus)
	mux.HandleFunc("GET /v1/grants", r.handleGrants)
	mux.HandleFunc("GET /healthz", r.handleHealth)

	// The relay may listen on a developer's loopback, which their browser reaches.
	return &http.Server{
		Handler:           http.NewCrossOriginProtection().Handler(mux),
		ReadHeaderTimeout: localReadLimit,
		ReadTimeout:       localReadLimit,
		WriteTimeout:      maxLocalWait + requestTimeout + confirmTimeout,
		IdleTimeout:       2 * time.Minute,
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		code, data = http.StatusInternalServerError, []byte(`{"error":"internal error"}`)
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(append(data, '\n'))
}

func (r *Relay) fail(w http.ResponseWriter, err error) {
	// A redirect is no answer from the approval service, nor one to pass on.
	up, ok := errors.AsType[*upstreamError](err)
	if ok && up.code >= http.StatusBadRequest {
		writeJSON(w, up.code, wire.Error{Error: up.msg})

		return
	}

	r.log.Warn("relay.request_failed", "err", err)
	writeJSON(w, http.StatusBadGateway, wire.Error{Error: "the approval service could not be reached"})
}

func (r *Relay) handleRequest(w http.ResponseWriter, req *http.Request) {
	var body wire.Request

	dec := json.NewDecoder(http.MaxBytesReader(w, req.Body, maxLocalBody))
	dec.DisallowUnknownFields()

	err := dec.Decode(&body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, wire.Error{Error: "invalid request: " + err.Error()})

		return
	}

	// Refused here too, so a bad name never leaves the workload's network.
	_, err = target.Parse(body.Host, body.Port, body.Protocol)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, wire.Error{Error: err.Error()})

		return
	}

	st, err := r.submit(req.Context(), body)
	if err != nil {
		r.fail(w, err)

		return
	}

	r.log.Info("relay.request_sent", "request", st.ID, "host", st.Host, "port", st.Port, "status", st.Status)
	writeJSON(w, http.StatusOK, r.withInForce(st))
}

// handleStatus waits for the approval service's decision, then, for an approval,
// until the filter has applied it, within one ?wait= budget.
func (r *Relay) handleStatus(w http.ResponseWriter, req *http.Request) {
	id := req.PathValue("id")

	_, err := hex.DecodeString(id)
	if err != nil || len(id) != idLength {
		writeJSON(w, http.StatusNotFound, wire.Error{Error: "not found"})

		return
	}

	wait := time.Duration(0)

	secs, err := strconv.Atoi(req.URL.Query().Get("wait"))
	if err == nil && secs > 0 {
		wait = min(time.Duration(secs)*time.Second, maxLocalWait)
	}

	deadline := time.Now().Add(wait)

	st, err := r.status(req.Context(), id, wait)
	if err != nil {
		r.fail(w, err)

		return
	}

	if st.Status == wire.StatusApproved && !st.Lapsed(r.now()) {
		r.waitInForce(req.Context(), st.GrantID, deadline)
	}

	writeJSON(w, http.StatusOK, r.withInForce(st))
}

func (r *Relay) waitInForce(ctx context.Context, grantID string, deadline time.Time) {
	for time.Now().Before(deadline) {
		changed := r.watch()
		if r.grantInForce(grantID) {
			return
		}

		select {
		case <-changed:
		case <-time.After(time.Until(deadline)):
			return
		case <-ctx.Done():
			return
		}
	}
}

func (r *Relay) grantInForce(id string) bool {
	grants, inForce, _ := r.state()
	if !inForce {
		return false
	}

	now := r.now()

	return slices.ContainsFunc(grants, func(g wire.Grant) bool { return g.ID == id && g.Expires.After(now) })
}

func (r *Relay) withInForce(st wire.RequestStatus) wire.RequestStatus {
	st.InForce = st.Status == wire.StatusApproved && r.grantInForce(st.GrantID)

	return st
}

func (r *Relay) handleGrants(w http.ResponseWriter, _ *http.Request) {
	grants, inForce, _ := r.state()
	now := r.now()
	out := wire.GrantList{Grants: []wire.Grant{}, InForce: inForce}

	for _, g := range grants {
		if g.Expires.After(now) {
			out.Grants = append(out.Grants, g)
		}
	}

	writeJSON(w, http.StatusOK, out)
}

func (r *Relay) handleHealth(w http.ResponseWriter, _ *http.Request) {
	_, inForce, synced := r.state()
	writeJSON(w, http.StatusOK, map[string]bool{"synced": synced, "inForce": inForce})
}
