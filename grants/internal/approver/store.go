package approver

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/target"
	"github.com/g0lab/g0efilter/grants/internal/wire"
)

// historyKeep is how long decided requests and lapsed grants stay listed.
const historyKeep = 24 * time.Hour

var (
	errNotFound   = errors.New("not found")
	errNotPending = errors.New("request is no longer pending")
	errNotActive  = errors.New("grant has lapsed or was revoked")
	errTooMany    = errors.New("too many requests")
	errState      = errors.New("damaged state file")
	errNotSaved   = errors.New("the change could not be saved")
	errUncertain  = errors.New("the state file was replaced but its directory could not be synced")
	errUnchanged  = errors.New("unchanged")
)

// request is one ask for a destination and its outcome.
type request struct {
	ID        string        `json:"id"`
	Workload  string        `json:"workload"`
	Target    target.Target `json:"target"`
	Minutes   int           `json:"minutes"`
	Reason    string        `json:"reason"`
	Status    string        `json:"status"`
	Created   time.Time     `json:"created"`
	Decided   time.Time     `json:"decided,omitzero"`
	DecidedBy string        `json:"decidedBy,omitempty"`
	Message   string        `json:"message,omitempty"`
	GrantID   string        `json:"grantId,omitempty"`
}

// grant is an approved destination for one workload until it lapses or is revoked.
type grant struct {
	ID        string        `json:"id"`
	Workload  string        `json:"workload"`
	Target    target.Target `json:"target"`
	Expires   time.Time     `json:"expires"`
	Approver  string        `json:"approver"`
	RequestID string        `json:"requestId"`
	Revoked   time.Time     `json:"revoked,omitzero"`
	RevokedBy string        `json:"revokedBy,omitempty"`
	// Lapsed records that the sweep has published this grant's expiry.
	Lapsed bool `json:"lapsed,omitempty"`
}

// open reports whether r still awaits a decision. The sweep marks a request
// expired only every so often; a decision must not land in between.
func (r *request) open(lifetime time.Duration, now time.Time) bool {
	return r.Status == wire.StatusPending && now.Sub(r.Created) < lifetime
}

// active reports an approval that still stands. Only the relay knows whether the
// workload's filter enforces it, which is what "in force" means.
func (g *grant) active(now time.Time) bool {
	return g != nil && g.Revoked.IsZero() && g.Expires.After(now)
}

type snapshot struct {
	Requests map[string]*request `json:"requests"`
	Grants   map[string]*grant   `json:"grants"`
	Versions map[string]uint64   `json:"versions"`
}

func (st snapshot) clone() snapshot {
	out := snapshot{
		Requests: make(map[string]*request, len(st.Requests)),
		Grants:   make(map[string]*grant, len(st.Grants)),
		Versions: maps.Clone(st.Versions),
	}

	for id, r := range st.Requests {
		copied := *r
		out.Requests[id] = &copied
	}

	for id, g := range st.Grants {
		copied := *g
		out.Grants[id] = &copied
	}

	return out
}

// store keeps requests and grants, persisted whole to one file on every change.
// changed is closed and replaced on each change, waking every long poll.
type store struct {
	mu      sync.Mutex
	path    string
	state   snapshot
	changed chan struct{}
	// syncDir makes a rename durable; a test replaces it.
	syncDir func(dir string) error
	// broken is set once a save may or may not have survived a crash; failed
	// tells the service to stop, so a restart reads back whichever it was.
	broken error
	failed chan error
}

func newStore(path string) (*store, error) {
	s := &store{
		path:    path,
		state:   snapshot{Requests: map[string]*request{}, Grants: map[string]*grant{}, Versions: map[string]uint64{}},
		changed: make(chan struct{}),
		syncDir: syncDir,
		failed:  make(chan error, 1),
	}

	if path == "" {
		return s, nil
	}

	data, err := os.ReadFile(path) //nolint:gosec // an operator-chosen state path
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}

	if err != nil {
		return nil, fmt.Errorf("read state: %w", err)
	}

	err = json.Unmarshal(data, &s.state)
	if err != nil {
		return nil, fmt.Errorf("parse state %s: %w", path, err)
	}

	if s.state.Requests == nil || s.state.Grants == nil || s.state.Versions == nil {
		return nil, fmt.Errorf("%w %s: missing sections", errState, path)
	}

	return s, nil
}

// persist writes st whole, then renames it into place, so a crash leaves the
// previous file intact. Callers hold mu.
func (s *store) persist(st snapshot) error {
	if s.path == "" {
		return nil
	}

	data, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".state-*")
	if err != nil {
		return fmt.Errorf("write state: %w", err)
	}

	defer func() { _ = os.Remove(tmp.Name()) }()

	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}

	closeErr := tmp.Close()

	err = errors.Join(err, closeErr)
	if err != nil {
		return fmt.Errorf("write state: %w", err)
	}

	err = os.Rename(tmp.Name(), s.path)
	if err != nil {
		return fmt.Errorf("replace state: %w", err)
	}

	err = s.syncDir(filepath.Dir(s.path))
	if err != nil {
		return fmt.Errorf("%w: %w", errUncertain, err)
	}

	return nil
}

// SECURITY: update applies change to a copy of the state and keeps it only once
// it is saved, so nothing is reported done, or signed, that a restart would
// undo. A change that returns an error is discarded. Callers hold mu.
func (s *store) update(change func(st *snapshot) error) error {
	if s.broken != nil {
		return fmt.Errorf("%w: %w", errNotSaved, s.broken)
	}

	next := s.state.clone()

	err := change(&next)
	if err != nil {
		return err
	}

	err = s.persist(next)
	if errors.Is(err, errUncertain) {
		s.broken = err

		select {
		case s.failed <- err:
		default:
		}
	}

	if err != nil {
		return fmt.Errorf("%w: %w", errNotSaved, err)
	}

	s.state = next

	close(s.changed)
	s.changed = make(chan struct{})

	return nil
}

// watch returns a channel closed at the next change.
func (s *store) watch() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.changed
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand.Read never fails on supported platforms

	return hex.EncodeToString(b)
}

// create records a request, or returns the pending one, or the active grant,
// already covering the same destination.
func (s *store) create(workload string, tgt target.Target, minutes int, reason string, lim Limits, now time.Time) (
	request, bool, error,
) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if r := s.covering(workload, tgt, lim.requestLifetime, now); r != nil {
		return *r, false, nil
	}

	pending, lastHour := s.counts(workload, now)
	if pending >= lim.MaxPending || lastHour >= lim.MaxPerHour {
		return request{}, false, errTooMany
	}

	r := request{
		ID: newID(), Workload: workload, Target: tgt, Minutes: minutes, Reason: reason,
		Status: wire.StatusPending, Created: now,
	}

	err := s.update(func(st *snapshot) error {
		st.Requests[r.ID] = &r

		return nil
	})
	if err != nil {
		return request{}, false, err
	}

	return r, true, nil
}

// covering returns the workload's open request or active grant for tgt.
// Callers hold mu.
func (s *store) covering(workload string, tgt target.Target, lifetime time.Duration, now time.Time) *request {
	for _, r := range s.state.Requests {
		if r.Workload != workload || r.Target != tgt {
			continue
		}

		if r.open(lifetime, now) ||
			r.Status == wire.StatusApproved && s.state.Grants[r.GrantID].active(now) {
			return r
		}
	}

	return nil
}

// counts returns the workload's pending requests and those made in the last
// hour. Callers hold mu.
func (s *store) counts(workload string, now time.Time) (int, int) {
	pending, lastHour := 0, 0

	for _, r := range s.state.Requests {
		if r.Workload != workload {
			continue
		}

		if r.Status == wire.StatusPending {
			pending++
		}

		if now.Sub(r.Created) < time.Hour {
			lastHour++
		}
	}

	return pending, lastHour
}

func (s *store) get(id string) (request, *grant, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	r, ok := s.state.Requests[id]
	if !ok {
		return request{}, nil, false
	}

	var g *grant

	if cur, found := s.state.Grants[r.GrantID]; found {
		copied := *cur
		g = &copied
	}

	return *r, g, true
}

// decision is one approver's answer to a pending request.
type decision struct {
	approver string
	minutes  int // approve only
	message  string
	lifetime time.Duration // how long a request stays open
}

func (s *store) approve(id string, d decision, now time.Time) (request, grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var (
		decided request
		made    grant
	)

	err := s.update(func(st *snapshot) error {
		r, err := openRequest(st, id, d.lifetime, now)
		if err != nil {
			return err
		}

		made = grant{
			ID: newID(), Workload: r.Workload, Target: r.Target, Approver: d.approver, RequestID: r.ID,
			Expires: now.Add(time.Duration(d.minutes) * time.Minute).Truncate(time.Second),
		}
		st.Grants[made.ID] = &made

		r.Status, r.Decided, r.DecidedBy, r.GrantID = wire.StatusApproved, now, d.approver, made.ID
		st.Versions[r.Workload]++
		decided = *r

		return nil
	})

	return decided, made, err
}

func (s *store) deny(id string, d decision, now time.Time) (request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var decided request

	err := s.update(func(st *snapshot) error {
		r, err := openRequest(st, id, d.lifetime, now)
		if err != nil {
			return err
		}

		r.Status, r.Decided, r.DecidedBy, r.Message = wire.StatusDenied, now, d.approver, d.message
		decided = *r

		return nil
	})

	return decided, err
}

func openRequest(st *snapshot, id string, lifetime time.Duration, now time.Time) (*request, error) {
	r, ok := st.Requests[id]
	if !ok {
		return nil, errNotFound
	}

	if !r.open(lifetime, now) {
		return nil, errNotPending
	}

	return r, nil
}

func (s *store) revoke(grantID, approver, message string, now time.Time) (grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var revoked grant

	err := s.update(func(st *snapshot) error {
		g, ok := st.Grants[grantID]
		if !ok {
			return errNotFound
		}

		if !g.active(now) {
			return errNotActive
		}

		g.Revoked, g.RevokedBy = now, approver

		if r, found := st.Requests[g.RequestID]; found {
			r.Status, r.Message = wire.StatusRevoked, message
		}

		st.Versions[g.Workload]++
		revoked = *g

		return nil
	})

	return revoked, err
}

func (s *store) grantSet(workload string, now time.Time) ([]grant, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var out []grant

	for _, g := range s.state.Grants {
		if g.Workload == workload && g.active(now) {
			out = append(out, *g)
		}
	}

	slices.SortFunc(out, func(a, b grant) int { return a.Expires.Compare(b.Expires) })

	return out, s.state.Versions[workload]
}

// list returns requests and grants for display, newest first.
func (s *store) list() ([]request, []grant) {
	s.mu.Lock()
	defer s.mu.Unlock()

	reqs := make([]request, 0, len(s.state.Requests))
	for _, r := range s.state.Requests {
		reqs = append(reqs, *r)
	}

	grants := make([]grant, 0, len(s.state.Grants))
	for _, g := range s.state.Grants {
		grants = append(grants, *g)
	}

	slices.SortFunc(reqs, func(a, b request) int { return b.Created.Compare(a.Created) })
	slices.SortFunc(grants, func(a, b grant) int { return b.Expires.Compare(a.Expires) })

	return reqs, grants
}

// sweep expires unanswered requests, publishes lapsed grants and forgets old
// history, returning the requests it expired.
func (s *store) sweep(lifetime time.Duration, now time.Time) ([]request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var expired []request

	err := s.update(func(st *snapshot) error {
		var requestsChanged bool

		expired, requestsChanged = sweepRequests(st, lifetime, now)
		if !sweepGrants(st, now) && !requestsChanged {
			return errUnchanged
		}

		return nil
	})
	if errors.Is(err, errUnchanged) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	return expired, nil
}

// sweepRequests expires and forgets requests in st.
func sweepRequests(st *snapshot, lifetime time.Duration, now time.Time) ([]request, bool) {
	var expired []request

	changed := false

	for id, r := range st.Requests {
		switch {
		case r.Status == wire.StatusPending && now.Sub(r.Created) >= lifetime:
			r.Status, r.Decided = wire.StatusExpired, now
			expired = append(expired, *r)
			changed = true
		case r.Status != wire.StatusPending && now.Sub(r.Decided) > historyKeep && !st.Grants[r.GrantID].active(now):
			delete(st.Requests, id)

			changed = true
		}
	}

	return expired, changed
}

// sweepGrants publishes each lapse once and forgets old grants in st.
func sweepGrants(st *snapshot, now time.Time) bool {
	changed := false

	for id, g := range st.Grants {
		if g.Revoked.IsZero() && !g.Lapsed && !g.Expires.After(now) {
			g.Lapsed = true
			st.Versions[g.Workload]++
			changed = true
		}

		if !g.active(now) && now.Sub(g.Expires) > historyKeep {
			delete(st.Grants, id)

			changed = true
		}
	}

	return changed
}

// syncDir flushes a directory's entries, so a rename into it survives a crash.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // the state file's own directory
	if err != nil {
		return fmt.Errorf("open state directory: %w", err)
	}

	err = d.Sync()

	return errors.Join(err, d.Close())
}
