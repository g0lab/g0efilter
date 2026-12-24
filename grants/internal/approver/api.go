package approver

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/wire"
)

const maxBody = 16 << 10

func writeJSON(w http.ResponseWriter, code int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		code, data = http.StatusInternalServerError, []byte(`{"error":"internal error"}`)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(append(data, '\n'))
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, wire.Error{Error: msg})
}

// decodeJSON reads one bounded JSON object with no fields beyond v's.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()

	err := dec.Decode(v)
	if err != nil {
		return fmt.Errorf("%w: %w", errInvalid, err)
	}

	return nil
}

// waitParam reads ?wait= in seconds, capped at maxWait.
func waitParam(r *http.Request) time.Duration {
	secs, err := strconv.Atoi(r.URL.Query().Get("wait"))
	if err != nil || secs <= 0 {
		return 0
	}

	return min(time.Duration(secs)*time.Second, maxWait)
}

// errorCode maps the service's errors to HTTP statuses; anything else is a 500
// whose detail stays in the log.
func errorCode(err error) (int, string) {
	switch {
	case errors.Is(err, errInvalid):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, errUnauthorized):
		return http.StatusUnauthorized, errUnauthorized.Error()
	case errors.Is(err, errForbidden):
		return http.StatusForbidden, errForbidden.Error()
	case errors.Is(err, errNotFound):
		return http.StatusNotFound, errNotFound.Error()
	case errors.Is(err, errNotPending), errors.Is(err, errNotActive):
		return http.StatusConflict, err.Error()
	case errors.Is(err, errTooMany):
		return http.StatusTooManyRequests, err.Error()
	case errors.Is(err, errNotSaved):
		return http.StatusServiceUnavailable, errNotSaved.Error()
	default:
		return http.StatusInternalServerError, "internal error"
	}
}

func (s *Service) fail(w http.ResponseWriter, err error) {
	code, msg := errorCode(err)
	if code == http.StatusInternalServerError {
		s.log.Error("grants.internal_error", "err", err)
	}

	writeError(w, code, msg)
}

func (s *Service) handleCreate(w http.ResponseWriter, r *http.Request) {
	var req wire.Request

	err := decodeJSON(w, r, &req)
	if err != nil {
		s.fail(w, err)

		return
	}

	err = s.auth.authenticate(r.Context(), r, req.Workload)
	if err != nil {
		s.log.Warn("grants.auth_failed", "workload", req.Workload, "remote", r.RemoteAddr, "err", err)
		s.fail(w, errUnauthorized)

		return
	}

	status, created, err := s.submit(req)
	if err != nil {
		s.log.Warn("grants.request_refused", "workload", req.Workload, "err", err)
		s.fail(w, err)

		return
	}

	code := http.StatusOK
	if created {
		code = http.StatusCreated
	}

	writeJSON(w, code, status)
}

// handleStatus answers an unknown request and another workload's alike, so a
// relay cannot learn which IDs exist.
func (s *Service) handleStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	req, _, ok := s.store.get(id)
	if !ok || s.auth.authenticate(r.Context(), r, req.Workload) != nil {
		s.fail(w, errNotFound)

		return
	}

	s.waitFor(r.Context(), waitParam(r), func() bool {
		req, _, _ = s.store.get(id)

		return req.Status != wire.StatusPending
	})

	req, g, _ := s.store.get(id)
	writeJSON(w, http.StatusOK, statusOf(req, g))
}

// handleGrantSet long-polls until the set moves past ?after=, then signs it.
func (s *Service) handleGrantSet(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")

	err := s.auth.authenticate(r.Context(), r, name)
	if err != nil {
		s.log.Warn("grants.auth_failed", "workload", name, "remote", r.RemoteAddr, "err", err)
		s.fail(w, errUnauthorized)

		return
	}

	nonce := r.URL.Query().Get("nonce")
	if !validNonce(nonce) {
		s.fail(w, fmt.Errorf("%w: nonce must be %d to %d letters, digits, - or _", errInvalid, minNonce, maxNonce))

		return
	}

	after, afterErr := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	if afterErr == nil {
		s.waitFor(r.Context(), waitParam(r), func() bool {
			_, version := s.store.grantSet(name, s.now())

			return version > after
		})
	}

	compact, err := s.signedGrantSet(name, nonce)
	if err != nil {
		s.fail(w, err)

		return
	}

	w.Header().Set("Content-Type", "application/jose")
	_, _ = w.Write([]byte(compact)) //nolint:gosec // a JWS served as application/jose, never rendered
}

const (
	minNonce = 16
	maxNonce = 128
)

// validNonce bounds what a relay can make the service echo into a signed set.
func validNonce(nonce string) bool {
	return len(nonce) >= minNonce && len(nonce) <= maxNonce && !strings.ContainsFunc(nonce, notNonceChar)
}

func notNonceChar(c rune) bool {
	return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_'
}

type adminDecision struct {
	Minutes int    `json:"minutes,omitempty"`
	Message string `json:"message,omitempty"`
}

type adminList struct {
	Requests []wire.RequestStatus `json:"requests"`
	Grants   []wire.Grant         `json:"grants"`
}

func (s *Service) handleAdminList(w http.ResponseWriter, _ *http.Request) {
	reqs, grants := s.store.list()
	now := s.now()
	out := adminList{Requests: []wire.RequestStatus{}, Grants: []wire.Grant{}}

	for _, r := range reqs {
		out.Requests = append(out.Requests, statusOf(r, nil))
	}

	for _, g := range grants {
		if g.active(now) {
			out.Grants = append(out.Grants, wireGrant(g))
		}
	}

	writeJSON(w, http.StatusOK, out)
}

func (s *Service) handleAdminDecide(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var d adminDecision

		err := decodeJSON(w, r, &d)
		if err != nil {
			s.fail(w, err)

			return
		}

		status, err := s.decide(r.PathValue("id"), peerName(r), approve, d.Minutes, d.Message)
		if err != nil {
			s.fail(w, err)

			return
		}

		writeJSON(w, http.StatusOK, status)
	}
}

func (s *Service) handleAdminRevoke(w http.ResponseWriter, r *http.Request) {
	var d adminDecision

	err := decodeJSON(w, r, &d)
	if err != nil {
		s.fail(w, err)

		return
	}

	status, err := s.revoke(r.PathValue("id"), peerName(r), d.Message)
	if err != nil {
		s.fail(w, err)

		return
	}

	writeJSON(w, http.StatusOK, status)
}
