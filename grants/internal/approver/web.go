package approver

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/wire"
)

//go:embed web
var webFiles embed.FS

const (
	recentShown = 20
	// noSuchRequest covers both cases, so it never tells an outsider which IDs exist.
	noSuchRequest = "There is no such request, or this account is not an approver for its workload."
)

//nolint:gochecknoglobals // read once from embedded files
var (
	pages = map[string]*template.Template{
		"index":   template.Must(template.ParseFS(webFiles, "web/base.html", "web/index.html")),
		"request": template.Must(template.ParseFS(webFiles, "web/base.html", "web/request.html")),
		"message": template.Must(template.ParseFS(webFiles, "web/base.html", "web/message.html")),
	}
	styleURL = "/static/style.css?v=" + styleVersion()
)

// styleVersion changes with the stylesheet, so an upgrade never meets a cached old one.
func styleVersion() string {
	css, err := webFiles.ReadFile("web/style.css")
	if err != nil {
		panic(err)
	}

	sum := sha256.Sum256(css)

	return hex.EncodeToString(sum[:6])
}

type requestRow struct {
	ID, Workload, Host, Destination, Reason, Age, Left, Outcome, Message string
	Minutes                                                              int
	// Open is set while the request can still be decided.
	Open bool
}

type grantRow struct {
	ID, RequestID, Workload, Host, Destination, Approver, Expires, Left string
}

type pageLink struct {
	URL, Text string
}

type page struct {
	Title    string
	Style    string
	User     string
	CSRF     string
	Now      string
	Message  string
	Link     pageLink
	Outsider bool // signed in, but an approver for no workload
	Pending  []requestRow
	Active   []grantRow
	Recent   []requestRow
	Request  *requestRow
	Grant    *grantRow
	Choices  []int
	Selected int
}

// span words a duration for a person, rounded down so time left is never overstated.
func span(d time.Duration) string {
	hours, minutes := int(d/time.Hour), int(d%time.Hour/time.Minute)

	switch {
	case d < time.Minute:
		return strconv.Itoa(max(int(d/time.Second), 0)) + " s"
	case hours == 0:
		return strconv.Itoa(minutes) + " min"
	case minutes == 0:
		return strconv.Itoa(hours) + " h"
	default:
		return strconv.Itoa(hours) + " h " + strconv.Itoa(minutes) + " min"
	}
}

func clock(t time.Time) string {
	return t.UTC().Format("15:04 UTC on 2 January")
}

// rowOf describes r as it stands now; g is the grant it led to, if still known.
func (s *Service) rowOf(r request, g *grant, now time.Time) requestRow {
	lifetime := s.cfg.Defaults.requestLifetime
	ended, note := outcome(r, g, now), r.Message

	// A grant revoked on these pages carries a note that says only who did it.
	if strings.EqualFold(note, ended) {
		note = ""
	}

	return requestRow{
		ID: r.ID, Workload: r.Workload, Host: r.Target.Host, Destination: r.Target.String(), Reason: r.Reason,
		Age: span(now.Sub(r.Created)), Left: span(r.Created.Add(lifetime).Sub(now)),
		Outcome: ended, Message: note, Minutes: r.Minutes, Open: r.open(lifetime, now),
	}
}

// outcome says how a request ended and by whom.
func outcome(r request, g *grant, now time.Time) string {
	switch r.Status {
	case wire.StatusApproved:
		if g.active(now) {
			return "Approved by " + r.DecidedBy + " until " + clock(g.Expires)
		}

		return "Approved by " + r.DecidedBy + ", now lapsed"
	case wire.StatusDenied:
		return "Denied by " + r.DecidedBy
	case wire.StatusRevoked:
		if g != nil && g.RevokedBy != "" {
			return "Revoked by " + g.RevokedBy
		}

		return "Revoked"
	default:
		return "Expired with no answer"
	}
}

func grantRowOf(g grant, now time.Time) grantRow {
	return grantRow{
		ID: g.ID, RequestID: g.RequestID, Workload: g.Workload, Host: g.Target.Host, Destination: g.Target.String(),
		Approver: g.Approver, Expires: clock(g.Expires), Left: span(g.Expires.Sub(now)),
	}
}

func (s *Service) webRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", s.withSession(s.handleIndex))
	mux.HandleFunc("GET /requests/{id}", s.withSession(s.handleRequestPage))
	mux.HandleFunc("POST /requests/{id}/decision", s.withSession(s.handleDecision))
	mux.HandleFunc("POST /grants/{id}/revoke", s.withSession(s.handleWebRevoke))
	mux.HandleFunc("POST /logout", s.withSession(s.handleLogout))
	mux.HandleFunc("GET /signed-out", s.handleSignedOut)
	mux.HandleFunc("GET /login", s.handleLogin)
	mux.HandleFunc("GET /callback", s.handleCallback)
	mux.HandleFunc("GET /static/style.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		http.ServeFileFS(w, r, webFiles, "web/style.css")
	})
}

func (s *Service) render(w http.ResponseWriter, code int, name string, p page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)

	p.Style = styleURL

	err := pages[name].ExecuteTemplate(w, "base", p)
	if err != nil {
		s.log.Error("grants.render_failed", "page", name, "err", err)
	}
}

// renderError explains a refusal, linking to the requests, or to sign-in for a
// visitor with no session.
func (s *Service) renderError(w http.ResponseWriter, code int, sess *session, msg string) {
	p := page{Title: http.StatusText(code), Message: msg, Link: pageLink{"/", "All requests"}}
	if sess == nil {
		p.Link = signInLink("/")
	} else {
		p.User, p.CSRF = sess.String(), sess.csrf
	}

	s.render(w, code, "message", p)
}

func signInLink(next string) pageLink {
	return pageLink{"/login?next=" + url.QueryEscape(next), "Sign in"}
}

// withSession sends a visitor with no session to sign in, and checks the CSRF
// token of every POST.
func (s *Service) withSession(next func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.web.sessionOf(r)
		if !ok {
			if r.Method != http.MethodGet {
				s.renderSessionEnded(w, r)

				return
			}

			http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.Path), http.StatusFound)

			return
		}

		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			if !validCSRF(sess, r.PostFormValue("csrf")) {
				s.renderError(w, http.StatusForbidden, sess, "The form was stale. Go back, reload and try again.")

				return
			}
		}

		next(w, r, sess)
	}
}

// renderSessionEnded leads back to the request being decided, whose form is lost.
func (s *Service) renderSessionEnded(w http.ResponseWriter, r *http.Request) {
	next := "/"
	if strings.HasPrefix(r.URL.Path, "/requests/") {
		next = "/requests/" + r.PathValue("id")
	}

	s.render(w, http.StatusForbidden, "message", page{
		Title: "Session ended", Message: "Your session has ended, so nothing was changed.", Link: signInLink(next),
	})
}

func (s *Service) handleIndex(w http.ResponseWriter, _ *http.Request, sess *session) {
	reqs, grants := s.store.list()
	now := s.now()
	p := page{
		Title: "Requests", User: sess.String(), CSRF: sess.csrf, Now: now.UTC().Format("15:04:05 UTC"),
		Outsider: !s.approvesAny(sess.identity),
	}
	made := map[string]*grant{}

	for _, g := range grants {
		made[g.ID] = &g

		if g.active(now) && s.mayDecide(sess.identity, g.Workload) {
			p.Active = append(p.Active, grantRowOf(g, now))
		}
	}

	for _, r := range reqs {
		if !s.mayDecide(sess.identity, r.Workload) {
			continue
		}

		row := s.rowOf(r, made[r.GrantID], now)

		switch {
		case row.Open:
			p.Pending = append(p.Pending, row)
		case !made[r.GrantID].active(now) && len(p.Recent) < recentShown:
			p.Recent = append(p.Recent, row)
		}
	}

	s.render(w, http.StatusOK, "index", p)
}

func (s *Service) approvesAny(id identity) bool {
	return slices.ContainsFunc(s.cfg.Workloads, func(w WorkloadConfig) bool { return s.mayDecide(id, w.Name) })
}

func (s *Service) handleRequestPage(w http.ResponseWriter, r *http.Request, sess *session) {
	s.renderRequest(w, http.StatusOK, r.PathValue("id"), sess, "")
}

// renderRequest shows a request as it stands, under msg if there is one. It hides
// a request from anyone who may not decide it.
func (s *Service) renderRequest(w http.ResponseWriter, code int, id string, sess *session, msg string) {
	req, g, ok := s.store.get(id)
	if !ok || !s.mayDecide(sess.identity, req.Workload) {
		s.renderError(w, http.StatusNotFound, sess, noSuchRequest)

		return
	}

	now := s.now()
	row := s.rowOf(req, g, now)
	p := page{
		Title: req.Target.Host + " for " + req.Workload, User: sess.String(), CSRF: sess.csrf, Message: msg, Request: &row,
	}

	if row.Open {
		wl, _ := s.cfg.workload(req.Workload)
		p.Choices = s.cfg.choices(wl)
		p.Selected = p.Choices[0]

		for _, c := range p.Choices {
			if c <= req.Minutes {
				p.Selected = c
			}
		}
	}

	if g.active(now) {
		gr := grantRowOf(*g, now)
		p.Grant = &gr
	}

	s.render(w, code, "request", p)
}

func (s *Service) handleDecision(w http.ResponseWriter, r *http.Request, sess *session) {
	id := r.PathValue("id")

	req, _, ok := s.store.get(id)
	if !ok || !s.mayDecide(sess.identity, req.Workload) {
		s.renderError(w, http.StatusNotFound, sess, noSuchRequest)

		return
	}

	action := r.PostFormValue("action")
	if action != "approve" && action != "deny" {
		s.renderError(w, http.StatusBadRequest, sess, "Choose Approve or Deny.")

		return
	}

	approve := action == "approve"
	minutes, _ := strconv.Atoi(r.PostFormValue("minutes"))

	if approve {
		wl, _ := s.cfg.workload(req.Workload)
		if !slices.Contains(s.cfg.choices(wl), minutes) {
			s.renderError(w, http.StatusBadRequest, sess, "Choose one of the offered lengths.")

			return
		}
	}

	_, err := s.decide(id, sess.String(), approve, minutes, r.PostFormValue("message"))
	if errors.Is(err, errNotPending) {
		s.renderRequest(w, http.StatusConflict, id, sess,
			"This answer was not recorded: the request was already decided or had expired. It stands as shown here.")

		return
	}

	if err != nil {
		code, msg := errorCode(err)
		s.renderError(w, code, sess, msg)

		return
	}

	http.Redirect(w, r, "/requests/"+url.PathEscape(req.ID), http.StatusSeeOther)
}

func (s *Service) handleWebRevoke(w http.ResponseWriter, r *http.Request, sess *session) {
	id := r.PathValue("id")

	_, grants := s.store.list()

	for _, g := range grants {
		if g.ID != id {
			continue
		}

		if !s.mayDecide(sess.identity, g.Workload) {
			break
		}

		_, err := s.revoke(id, sess.String(), "revoked by "+sess.String())
		if errors.Is(err, errNotActive) {
			s.renderRequest(w, http.StatusConflict, g.RequestID, sess,
				"There was nothing to revoke: the grant had already ended.")

			return
		}

		if err != nil {
			code, msg := errorCode(err)
			s.renderError(w, code, sess, msg)

			return
		}

		http.Redirect(w, r, "/requests/"+g.RequestID, http.StatusSeeOther)

		return
	}

	s.renderError(w, http.StatusNotFound, sess, "No such grant.")
}

func (s *Service) handleLogin(w http.ResponseWriter, r *http.Request) {
	err := s.web.start(r.Context(), w, r)
	if err != nil {
		s.log.Error("grants.signin_failed", "err", err)
		s.render(w, http.StatusBadGateway, "message", page{
			Title: "Sign-in unavailable", Message: "The identity provider could not be reached.",
			Link: pageLink{"/login?next=" + url.QueryEscape(localPath(r.URL.Query().Get("next"))), "Try again"},
		})
	}
}

func (s *Service) handleCallback(w http.ResponseWriter, r *http.Request) {
	err := s.web.finish(r.Context(), w, r)
	if err != nil {
		s.log.Warn("grants.signin_failed", "remote", r.RemoteAddr, "err", err)
		s.renderError(w, http.StatusForbidden, nil, "Sign-in failed. Start again from the review link.")
	}
}

func (s *Service) handleLogout(w http.ResponseWriter, r *http.Request, _ *session) {
	s.web.end(w, r)
	http.Redirect(w, r, "/signed-out", http.StatusSeeOther)
}

// handleSignedOut stops short of sign-in, which a provider that still knows the
// approver would complete by itself.
func (s *Service) handleSignedOut(w http.ResponseWriter, _ *http.Request) {
	s.render(w, http.StatusOK, "message", page{
		Title: "Signed out", Message: "You have signed out here. Your identity provider may still be signed in.",
		Link: signInLink("/"),
	})
}
