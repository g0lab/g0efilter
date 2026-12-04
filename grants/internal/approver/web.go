package approver

import (
	"embed"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/wire"
)

//go:embed web
var webFiles embed.FS

const recentShown = 20

//nolint:gochecknoglobals // parsed once from embedded files
var pages = map[string]*template.Template{
	"index":   template.Must(template.ParseFS(webFiles, "web/base.html", "web/index.html")),
	"request": template.Must(template.ParseFS(webFiles, "web/base.html", "web/request.html")),
	"error":   template.Must(template.ParseFS(webFiles, "web/base.html", "web/error.html")),
}

type requestRow struct {
	ID, Workload, Destination, Reason, Status, Age, DecidedBy, Message string
	Minutes                                                            int
}

type grantRow struct {
	ID, Workload, Destination, Approver, Expires, Left string
}

type page struct {
	Title    string
	User     string
	CSRF     string
	Error    string
	Pending  []requestRow
	Active   []grantRow
	Recent   []requestRow
	Request  *requestRow
	Grant    *grantRow
	Choices  []int
	Selected int
}

func since(t, now time.Time) string {
	return now.Sub(t).Round(time.Second).String()
}

func rowOf(r request, now time.Time) requestRow {
	return requestRow{
		ID: r.ID, Workload: r.Workload, Destination: r.Target.String(), Reason: r.Reason, Status: r.Status,
		Age: since(r.Created, now), DecidedBy: r.DecidedBy, Message: r.Message, Minutes: r.Minutes,
	}
}

func grantRowOf(g grant, now time.Time) grantRow {
	return grantRow{
		ID: g.ID, Workload: g.Workload, Destination: g.Target.String(), Approver: g.Approver,
		Expires: g.Expires.UTC().Format(time.RFC3339), Left: g.Expires.Sub(now).Round(time.Second).String(),
	}
}

func (s *Service) webRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", s.withSession(s.handleIndex))
	mux.HandleFunc("GET /requests/{id}", s.withSession(s.handleRequestPage))
	mux.HandleFunc("POST /requests/{id}/decision", s.withSession(s.handleDecision))
	mux.HandleFunc("POST /grants/{id}/revoke", s.withSession(s.handleWebRevoke))
	mux.HandleFunc("POST /logout", s.withSession(s.handleLogout))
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

	err := pages[name].ExecuteTemplate(w, "base", p)
	if err != nil {
		s.log.Error("grants.render_failed", "page", name, "err", err)
	}
}

func (s *Service) renderError(w http.ResponseWriter, code int, sess *session, msg string) {
	p := page{Title: http.StatusText(code), Error: msg}
	if sess != nil {
		p.User, p.CSRF = sess.String(), sess.csrf
	}

	s.render(w, code, "error", p)
}

// withSession sends a visitor with no session to sign in, and checks the CSRF
// token of every POST.
func (s *Service) withSession(next func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.web.sessionOf(r)
		if !ok {
			if r.Method != http.MethodGet {
				s.renderError(w, http.StatusForbidden, nil, "Your session has ended. Sign in again.")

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

func (s *Service) handleIndex(w http.ResponseWriter, _ *http.Request, sess *session) {
	reqs, grants := s.store.list()
	now := s.now()
	p := page{Title: "Requests", User: sess.String(), CSRF: sess.csrf}

	for _, r := range reqs {
		if !s.mayDecide(sess.identity, r.Workload) {
			continue
		}

		switch {
		case r.Status == wire.StatusPending:
			p.Pending = append(p.Pending, rowOf(r, now))
		case len(p.Recent) < recentShown:
			p.Recent = append(p.Recent, rowOf(r, now))
		}
	}

	for _, g := range grants {
		if g.active(now) && s.mayDecide(sess.identity, g.Workload) {
			p.Active = append(p.Active, grantRowOf(g, now))
		}
	}

	s.render(w, http.StatusOK, "index", p)
}

// handleRequestPage hides a request from anyone who may not decide it.
func (s *Service) handleRequestPage(w http.ResponseWriter, r *http.Request, sess *session) {
	req, g, ok := s.store.get(r.PathValue("id"))
	if !ok || !s.mayDecide(sess.identity, req.Workload) {
		s.renderError(w, http.StatusNotFound, sess, "No such request.")

		return
	}

	now := s.now()
	row := rowOf(req, now)
	p := page{Title: "Request", User: sess.String(), CSRF: sess.csrf, Request: &row}

	if req.Status == wire.StatusPending {
		w, _ := s.cfg.workload(req.Workload)
		p.Choices = s.cfg.choices(w)
		p.Selected = p.Choices[0]

		for _, c := range p.Choices {
			if c <= req.Minutes {
				p.Selected = c
			}
		}

		p.Pending = []requestRow{row}
	}

	if g != nil && g.active(now) {
		gr := grantRowOf(*g, now)
		p.Grant = &gr
	}

	s.render(w, http.StatusOK, "request", p)
}

func (s *Service) handleDecision(w http.ResponseWriter, r *http.Request, sess *session) {
	id := r.PathValue("id")

	req, _, ok := s.store.get(id)
	if !ok || !s.mayDecide(sess.identity, req.Workload) {
		s.renderError(w, http.StatusNotFound, sess, "No such request.")

		return
	}

	approve := r.PostFormValue("action") == "approve"
	minutes, _ := strconv.Atoi(r.PostFormValue("minutes"))

	if approve {
		wl, _ := s.cfg.workload(req.Workload)
		if !slices.Contains(s.cfg.choices(wl), minutes) {
			s.renderError(w, http.StatusBadRequest, sess, "Choose one of the offered lengths.")

			return
		}
	}

	_, err := s.decide(id, sess.String(), approve, minutes, r.PostFormValue("message"))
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
		s.renderError(w, http.StatusBadGateway, nil, "The identity provider could not be reached.")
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
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
