package approver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 30 * time.Second
	writeTimeout      = maxWait + 30*time.Second
	idleTimeout       = 2 * time.Minute
	shutdownTimeout   = 10 * time.Second
	maxHeaderBytes    = 64 << 10
	// certReload bounds how long a renewed certificate waits to be served.
	certReload = time.Minute

	contentSecurityPolicy = "default-src 'none'; style-src 'self'; form-action 'self'; " +
		"frame-ancestors 'none'; base-uri 'none'"
)

var errNotSocket = errors.New("exists and is not a socket")

// Handler serves relays, approvers' browsers and health checks.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/requests", s.handleCreate)
	mux.HandleFunc("GET /v1/requests/{id}", s.handleStatus)
	mux.HandleFunc("GET /v1/workloads/{name}/grantset", s.handleGrantSet)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	if s.web != nil {
		s.webRoutes(mux)
	}

	// Cross-origin browser requests are refused outright, on top of each form's CSRF token.
	protected := http.NewCrossOriginProtection().Handler(mux)

	return securityHeaders(protected, strings.HasPrefix(s.cfg.PublicURL, "https://"))
}

// AdminHandler serves the local admin socket, whose file permissions are its
// authentication.
func (s *Service) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/admin/requests", s.handleAdminList)
	mux.HandleFunc("POST /v1/admin/requests/{id}/approve", s.handleAdminDecide(true))
	mux.HandleFunc("POST /v1/admin/requests/{id}/deny", s.handleAdminDecide(false))
	mux.HandleFunc("POST /v1/admin/grants/{id}/revoke", s.handleAdminRevoke)

	return mux
}

func securityHeaders(next http.Handler, https bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", contentSecurityPolicy)

		if https {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}

		next.ServeHTTP(w, r)
	})
}

type peerKey struct{}

// peerContext names the admin socket's caller by its kernel-reported uid.
func peerContext(ctx context.Context, c net.Conn) context.Context {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return ctx
	}

	raw, err := uc.SyscallConn()
	if err != nil {
		return ctx
	}

	var cred *unix.Ucred

	_ = raw.Control(func(fd uintptr) {
		cred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})

	if cred == nil {
		return ctx
	}

	return context.WithValue(ctx, peerKey{}, "local:uid="+strconv.FormatUint(uint64(cred.Uid), 10))
}

func peerName(r *http.Request) string {
	if name, ok := r.Context().Value(peerKey{}).(string); ok {
		return name
	}

	return "local"
}

func newServer(h http.Handler, lg *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(lg.Handler(), slog.LevelWarn),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
}

// certLoader serves the certificate files, read again as they are renewed.
type certLoader struct {
	cfg TLSConfig
	log *slog.Logger
	now func() time.Time

	mu   sync.Mutex
	cert *tls.Certificate
	read time.Time
}

func newCertLoader(cfg TLSConfig, lg *slog.Logger) (*certLoader, error) {
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("tls certificate: %w", err)
	}

	return &certLoader{cfg: cfg, log: lg, now: time.Now, cert: &cert, read: time.Now()}, nil
}

// get keeps the certificate in use when the files cannot be read, as they may be
// halfway through being replaced.
func (l *certLoader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if now := l.now(); now.Sub(l.read) >= certReload {
		l.read = now

		cert, err := tls.LoadX509KeyPair(l.cfg.CertFile, l.cfg.KeyFile)
		if err != nil {
			l.log.Error("grants.tls_reload_failed", "err", err)
		} else {
			l.cert = &cert
		}
	}

	return l.cert, nil
}

// listenAdmin replaces a stale socket from an earlier run, never anything else,
// and leaves the new one usable by its owner only.
func listenAdmin(ctx context.Context, path string) (net.Listener, error) {
	st, err := os.Lstat(path)
	if err == nil {
		if st.Mode()&fs.ModeSocket == 0 {
			return nil, fmt.Errorf("admin socket %s %w", path, errNotSocket)
		}

		err = os.Remove(path)
		if err != nil {
			return nil, fmt.Errorf("remove stale admin socket: %w", err)
		}
	}

	var lc net.ListenConfig

	// SECURITY: the socket is created owner-only, so no other user can connect
	// in the moment before the chmod below; the umask is restored at once.
	old := syscall.Umask(0o177)
	ln, err := lc.Listen(ctx, "unix", path)

	syscall.Umask(old)

	if err != nil {
		return nil, fmt.Errorf("listen on admin socket: %w", err)
	}

	err = os.Chmod(path, 0o600)
	if err != nil {
		_ = ln.Close()

		return nil, fmt.Errorf("restrict admin socket: %w", err)
	}

	return ln, nil
}

// Run serves until ctx ends or a listener fails.
func Run(ctx context.Context, cfg *Config, lg *slog.Logger) error {
	svc, err := New(cfg, lg)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	go svc.notify.run(ctx)
	go svc.sweepLoop(ctx)

	servers, errs, err := svc.listen(ctx)
	if err != nil {
		return err
	}

	lg.Info("grants.approver_started", "listen", cfg.Listen, "public_url", cfg.PublicURL,
		"tls", cfg.TLS != nil, "oidc", cfg.OIDC != nil, "admin_socket", cfg.AdminSocket,
		"workloads", len(cfg.Workloads), "notify", svc.notify.enabled())

	select {
	case <-ctx.Done():
	case err = <-errs:
	case err = <-svc.store.failed:
		lg.Error("grants.state_uncertain", "err", err,
			"hint", "stopping so the restart reads back whether the last change was saved")
	}

	shutdownCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer stop()

	for _, srv := range servers {
		_ = srv.Shutdown(shutdownCtx)
	}

	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}

	return err
}

// publicServer serves relays and browsers, ending their long polls as it shuts down.
func (s *Service) publicServer() (*http.Server, error) {
	srv := newServer(s.Handler(), s.log)
	srv.RegisterOnShutdown(sync.OnceFunc(func() { close(s.stopping) }))

	if s.cfg.TLS != nil {
		certs, err := newCertLoader(*s.cfg.TLS, s.log)
		if err != nil {
			return nil, err
		}

		srv.TLSConfig.GetCertificate = certs.get
	}

	return srv, nil
}

func (s *Service) listen(ctx context.Context) ([]*http.Server, <-chan error, error) {
	public, err := s.publicServer()
	if err != nil {
		return nil, nil, err
	}

	var lc net.ListenConfig

	ln, err := lc.Listen(ctx, "tcp", s.cfg.Listen)
	if err != nil {
		return nil, nil, fmt.Errorf("listen on %s: %w", s.cfg.Listen, err)
	}

	errs := make(chan error, 2)

	go func() {
		if s.cfg.TLS != nil {
			errs <- public.ServeTLS(ln, "", "")
		} else {
			errs <- public.Serve(ln)
		}
	}()

	if s.cfg.AdminSocket == "" {
		return []*http.Server{public}, errs, nil
	}

	adminLn, err := listenAdmin(ctx, s.cfg.AdminSocket)
	if err != nil {
		_ = public.Close()

		return nil, nil, err
	}

	admin := newServer(s.AdminHandler(), s.log)
	admin.ConnContext = peerContext

	go func() { errs <- admin.Serve(adminLn) }()

	return []*http.Server{public, admin}, errs, nil
}
