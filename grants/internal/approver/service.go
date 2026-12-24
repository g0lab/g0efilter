package approver

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/keys"
	"github.com/g0lab/g0efilter/grants/internal/target"
	"github.com/g0lab/g0efilter/grants/internal/wire"
)

const (
	// grantSetLife is how long a signed grant set stays acceptable; relays poll
	// far more often, so a captured set is soon useless.
	grantSetLife  = 5 * time.Minute
	sweepInterval = 10 * time.Second
	maxWait       = 60 * time.Second
)

var (
	errInvalid   = errors.New("invalid request")
	errForbidden = errors.New("not an approver for this workload")
	errKeys      = errors.New("approver keys")
)

// Service is the approval service.
type Service struct {
	cfg    *Config
	store  *store
	signer ed25519.PrivateKey
	auth   *workloadAuth
	web    *webAuth
	notify *notifier
	log    *slog.Logger
	now    func() time.Time
	// stopping ends every long poll, which would otherwise hold up a shutdown.
	stopping chan struct{}
}

// New loads the keys, state and integrations a config names.
func New(cfg *Config, lg *slog.Logger) (*Service, error) {
	signer, err := keys.LoadPrivate(cfg.SigningKeyFile)
	if err != nil {
		return nil, fmt.Errorf("%w: signing key: %w", errKeys, err)
	}

	selfKey, err := loadSelfKey(cfg.TokenPublicKeyFile)
	if err != nil {
		return nil, err
	}

	st, err := newStore(cfg.StateFile)
	if err != nil {
		return nil, err
	}

	n, err := newNotifier(cfg.Notify, lg)
	if err != nil {
		return nil, err
	}

	n.web, n.admin = cfg.OIDC != nil, cfg.AdminSocket != ""

	svc := &Service{
		cfg: cfg, store: st, signer: signer, auth: newWorkloadAuth(cfg, selfKey), notify: n, log: lg, now: time.Now,
		stopping: make(chan struct{}),
	}

	if cfg.OIDC != nil {
		svc.web, err = newWebAuth(cfg.OIDC, cfg.PublicURL)
		if err != nil {
			return nil, err
		}
	}

	return svc, nil
}

func loadSelfKey(path string) (ed25519.PublicKey, error) {
	if path == "" {
		return nil, nil
	}

	pubs, err := keys.LoadPublic(path)
	if err != nil {
		return nil, fmt.Errorf("%w: token public key: %w", errKeys, err)
	}

	if len(pubs) != 1 {
		return nil, fmt.Errorf("%w: tokenPublicKeyFile must hold one key", errConfig)
	}

	return pubs[0], nil
}

func (s *Service) reviewURL(id string) string {
	return s.cfg.PublicURL + "/requests/" + id
}

func statusOf(r request, g *grant) wire.RequestStatus {
	st := wire.RequestStatus{
		ID: r.ID, Workload: r.Workload, Host: r.Target.Host, Port: r.Target.Port, Protocol: r.Target.Protocol,
		Minutes: r.Minutes, Reason: r.Reason, Status: r.Status, Created: r.Created, GrantID: r.GrantID,
		Message: r.Message,
	}

	if g != nil {
		expires := g.Expires
		st.Expires = &expires
	}

	return st
}

// submit validates a workload's request against its limits and records it. The
// bool reports whether a new request was made, rather than an existing one found.
func (s *Service) submit(req wire.Request) (wire.RequestStatus, bool, error) {
	w, ok := s.cfg.workload(req.Workload)
	if !ok {
		return wire.RequestStatus{}, false, errUnauthorized
	}

	tgt, reason, err := s.checkRequest(w, req)
	if err != nil {
		return wire.RequestStatus{}, false, err
	}

	minutes := req.Minutes
	if minutes <= 0 {
		minutes = s.cfg.choices(w)[0]
	}

	r, created, err := s.store.create(w.Name, tgt, min(minutes, w.MaxMinutes), reason, s.cfg.Defaults, s.now())
	if err != nil {
		s.logWrite(err)

		return wire.RequestStatus{}, false, err
	}

	_, g, _ := s.store.get(r.ID)
	status := statusOf(r, g)

	if created {
		s.record("grants.request_created", status, "")
		s.publish(EventRequestCreated, status, "")
	}

	return status, created, nil
}

// checkRequest returns the request's destination and cleaned reason, or why the
// workload may not ask for it.
func (s *Service) checkRequest(w *WorkloadConfig, req wire.Request) (target.Target, string, error) {
	tgt, err := target.Parse(req.Host, req.Port, req.Protocol)
	if err != nil {
		return target.Target{}, "", fmt.Errorf("%w: %w", errInvalid, err)
	}

	err = s.permitted(w, tgt)
	if err != nil {
		return target.Target{}, "", err
	}

	reason := cleanText(req.Reason)
	if reason == "" {
		return target.Target{}, "", fmt.Errorf("%w: a reason is required", errInvalid)
	}

	return tgt, reason, nil
}

// permitted checks tgt against the workload's ports and the never list as they
// stand now, which may be stricter than when it was asked for or granted.
func (s *Service) permitted(w *WorkloadConfig, tgt target.Target) error {
	if !slices.Contains(w.Ports, tgt.Protocol+"/"+strconv.Itoa(tgt.Port)) {
		return fmt.Errorf("%w: %s/%d is not a port this workload may ask for (%s)",
			errInvalid, tgt.Protocol, tgt.Port, strings.Join(w.Ports, ", "))
	}

	// Both sides lose case and a trailing dot, which name the same host in DNS.
	host := strings.TrimSuffix(strings.ToLower(tgt.Host), ".")

	for _, never := range s.cfg.Never {
		never = strings.TrimSuffix(strings.ToLower(never), ".")
		if host == never || strings.HasSuffix(host, "."+never) {
			return fmt.Errorf("%w: %s is never granted", errInvalid, tgt.Host)
		}
	}

	return nil
}

// decide approves or denies a pending request as actor. Callers check that
// actor may decide for the request's workload.
func (s *Service) decide(id, actor string, approve bool, minutes int, message string) (wire.RequestStatus, error) {
	r, _, ok := s.store.get(id)
	if !ok {
		return wire.RequestStatus{}, errNotFound
	}

	w, ok := s.cfg.workload(r.Workload)
	if !ok {
		return wire.RequestStatus{}, errNotFound
	}

	d := decision{approver: actor, minutes: minutes, message: cleanText(message), lifetime: s.cfg.Defaults.requestLifetime}

	if !approve {
		denied, err := s.store.deny(id, d, s.now())
		if err != nil {
			s.logWrite(err)

			return wire.RequestStatus{}, err
		}

		status := statusOf(denied, nil)
		s.record("grants.request_denied", status, actor)
		s.publish(EventRequestDenied, status, actor)

		return status, nil
	}

	if d.minutes <= 0 {
		d.minutes = r.Minutes
	}

	if d.minutes > w.MaxMinutes {
		return wire.RequestStatus{}, fmt.Errorf("%w: at most %d minutes for %s", errInvalid, w.MaxMinutes, w.Name)
	}

	err := s.permitted(w, r.Target)
	if err != nil {
		return wire.RequestStatus{}, err
	}

	approved, g, err := s.store.approve(id, d, s.now())
	if err != nil {
		s.logWrite(err)

		return wire.RequestStatus{}, err
	}

	status := statusOf(approved, &g)
	s.record("grants.request_approved", status, actor)
	s.publish(EventRequestApproved, status, actor)

	return status, nil
}

func (s *Service) revoke(grantID, actor, message string) (wire.RequestStatus, error) {
	g, err := s.store.revoke(grantID, actor, cleanText(message), s.now())
	if err != nil {
		s.logWrite(err)

		return wire.RequestStatus{}, err
	}

	r, _, _ := s.store.get(g.RequestID)
	status := statusOf(r, &g)
	s.record("grants.grant_revoked", status, actor)
	s.publish(EventGrantRevoked, status, actor)

	return status, nil
}

func (s *Service) mayDecide(id identity, workload string) bool {
	w, ok := s.cfg.workload(workload)

	return ok && id.allowed(s.cfg.approversFor(w))
}

func (s *Service) signedGrantSet(workload, nonce string) (string, error) {
	w, ok := s.cfg.workload(workload)
	if !ok {
		return "", errUnauthorized
	}

	now := s.now()
	grants, version := s.store.grantSet(workload, now)

	set := wire.GrantSet{
		Issuer: s.cfg.PublicURL, Audience: workload, IssuedAt: now.Unix(),
		Expiry: now.Add(grantSetLife).Unix(), Version: version, Nonce: nonce, Grants: make([]wire.Grant, 0, len(grants)),
	}

	for _, g := range grants {
		// A grant made before the config was tightened is withheld, not signed again.
		if s.permitted(w, g.Target) == nil {
			set.Grants = append(set.Grants, wireGrant(g))
		}
	}

	compact, err := keys.SignGrantSet(s.signer, set)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errKeys, err)
	}

	return compact, nil
}

func wireGrant(g grant) wire.Grant {
	return wire.Grant{
		ID: g.ID, Host: g.Target.Host, Port: g.Target.Port, Protocol: g.Target.Protocol,
		Expires: g.Expires.UTC(), Approver: g.Approver, Request: g.RequestID,
	}
}

// waitFor blocks until done holds, wait passes, ctx ends or the service stops. The change channel
// is taken before done is checked, so no change between the two is missed.
func (s *Service) waitFor(ctx context.Context, wait time.Duration, done func() bool) {
	if wait <= 0 {
		return
	}

	timer := time.NewTimer(min(wait, maxWait))
	defer timer.Stop()

	for {
		changed := s.store.watch()

		if done() {
			return
		}

		select {
		case <-changed:
		case <-timer.C:
			return
		case <-ctx.Done():
			return
		case <-s.stopping:
			return
		}
	}
}

func (s *Service) sweepLoop(ctx context.Context) {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			expired, err := s.store.sweep(s.cfg.Defaults.requestLifetime, s.now())
			s.logWrite(err)

			for _, r := range expired {
				status := statusOf(r, nil)
				s.record("grants.request_expired", status, "")
				s.publish(EventRequestExpired, status, "")
			}
		}
	}
}

// logWrite logs err if a save failed; any other error is a refusal.
func (s *Service) logWrite(err error) {
	if errors.Is(err, errNotSaved) {
		s.log.Error("grants.state_write_failed", "err", err)
	}
}

// record writes an audit event: what was asked or decided, for whom and by whom.
func (s *Service) record(event string, st wire.RequestStatus, actor string) {
	attrs := []any{
		"request", st.ID, "workload", st.Workload, "host", st.Host, "port", st.Port, "protocol", st.Protocol,
		"minutes", st.Minutes, "status", st.Status, "reason", st.Reason,
	}

	if actor != "" {
		attrs = append(attrs, "actor", actor)
	}

	if st.Expires != nil {
		attrs = append(attrs, "expires", st.Expires.UTC().Format(time.RFC3339))
	}

	if st.Message != "" {
		attrs = append(attrs, "message", st.Message)
	}

	s.log.Info(event, attrs...)
}

func (s *Service) publish(eventType string, st wire.RequestStatus, actor string) {
	s.notify.publish(cloudEvent{
		SpecVersion: "1.0", ID: newID(), Source: s.cfg.PublicURL, Type: eventType, Subject: st.Workload,
		Time: s.now().UTC(), DataContentType: "application/json",
		Data: eventData{RequestStatus: st, ReviewURL: s.reviewURL(st.ID), Actor: actor},
	})
}
