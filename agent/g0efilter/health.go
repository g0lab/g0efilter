package g0efilter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"
)

const healthDialTimeout = 2 * time.Second

// reloadGrace bounds drift before readiness fails, because kubelet projects a ConfigMap asynchronously.
const reloadGrace = 90 * time.Second

// Abstract Unix sockets need neither a writable root filesystem nor a visible TCP port.
const healthSocketPrefix = "@g0efilter-health"

// healthSocketMode lets a relay running as g0efilter's user or group connect.
const healthSocketMode = 0o660

var (
	errHealthSocketPath  = errors.New("HEALTH_SOCKET_PATH must be an absolute path")
	errHealthSocketTaken = errors.New("HEALTH_SOCKET_PATH names something other than a socket")
)

// healthSocketName is per network namespace, so host-network sidecars separate on their proxy ports.
func healthSocketName(cfg config) string {
	return fmt.Sprintf("%s-%s-%s-%s", healthSocketPrefix, cfg.httpPort, cfg.httpsPort, cfg.dnsPort)
}

type runtimeHealth struct {
	mu         sync.RWMutex
	applied    string
	grants     string
	grantsGen  uint64
	ports      []string
	driftSince time.Time
	rejected   bool
	unreadable bool
}

// healthSnapshot is read by the healthcheck command and by an approval relay,
// which waits for GrantsHash to match the grants file it wrote.
type healthSnapshot struct {
	Ports      []string `json:"ports"`
	Ready      bool     `json:"ready"`
	Reason     string   `json:"reason,omitempty"`
	GrantsHash string   `json:"grantsHash,omitempty"`
}

// applyGrants records the grants file now in force; empty when none is.
func (h *runtimeHealth) applyGrants(hash string) {
	if h == nil {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.grantsGen++
	h.grants = hash
}

// SECURITY: a relay tells its workload a grant works once hash is reported, so it
// is reported only once listening closes, unless a later call or stopped comes first.
func (h *runtimeHealth) applyGrantsOnceListening(hash string, listening, stopped <-chan struct{}) {
	if h == nil {
		return
	}

	select {
	case <-listening:
		h.applyGrants(hash)

		return
	default:
	}

	h.mu.Lock()
	h.grantsGen++
	gen := h.grantsGen
	h.grants = ""
	h.mu.Unlock()

	go func() {
		select {
		case <-listening:
		case <-stopped:
			return
		}

		h.mu.Lock()
		defer h.mu.Unlock()

		if h.grantsGen == gen {
			h.grants = hash
		}
	}()
}

// applyOK records a successful apply and clears any outstanding drift.
func (h *runtimeHealth) applyOK(cfg config, hash string) {
	if h == nil {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.applied = hash
	h.driftSince = time.Time{}
	h.rejected = false
	h.unreadable = false

	h.ports = []string{cfg.httpPort, cfg.httpsPort}
	if isDNSMode(cfg.mode) {
		h.ports = []string{cfg.dnsPort}
	}
}

// applyFailed records that the mounted policy was rejected; the previous one stays enforced.
func (h *runtimeHealth) applyFailed() {
	if h == nil {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.rejected = true
}

// readFailed starts the drift clock when the mounted policy cannot be read at all:
// the last applied rules stay in force with nothing left to compare them against.
func (h *runtimeHealth) readFailed(now time.Time) {
	if h == nil {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.unreadable = true

	if h.driftSince.IsZero() {
		h.driftSince = now
	}
}

// observe starts the drift clock the first tick the mounted policy differs from the applied one.
func (h *runtimeHealth) observe(diskHash string, now time.Time) {
	if h == nil || diskHash == "" {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.unreadable = false

	if diskHash == h.applied {
		h.driftSince = time.Time{}
		h.rejected = false

		return
	}

	if h.driftSince.IsZero() {
		h.driftSince = now
	}
}

func (h *runtimeHealth) snapshot(now time.Time) healthSnapshot {
	h.mu.RLock()
	defer h.mu.RUnlock()

	snapshot := healthSnapshot{Ports: append([]string(nil), h.ports...), Ready: true, GrantsHash: h.grants}

	if h.driftSince.IsZero() || now.Sub(h.driftSince) <= reloadGrace {
		return snapshot
	}

	snapshot.Ready = false
	snapshot.Reason = "the mounted policy has not been applied within the reload grace period"

	switch {
	case h.unreadable:
		snapshot.Reason = "the mounted policy could not be read within the reload grace period"
	case h.rejected:
		snapshot.Reason = "the mounted policy was rejected; the previous one is still enforced"
	}

	return snapshot
}

// SECURITY: this serves the abstract socket the probes use and, with
// HEALTH_SOCKET_PATH, the same snapshot on that file. Anything in the network
// namespace can reach an abstract socket, or bind its name first; a file in a
// directory only g0efilter and an approval relay mount is out of the workload's
// reach, so the relay trusts only that.
func startHealthServer(ctx context.Context, tracked *group, cfg config, lg *slog.Logger) error {
	var lc net.ListenConfig

	socket := healthSocketName(cfg)

	listener, err := lc.Listen(ctx, "unix", socket)
	if err != nil {
		return fmt.Errorf("listen for health checks on %s: %w", socket, err)
	}

	listeners := []net.Listener{listener}

	if cfg.healthSocketPath != "" {
		file, fileErr := listenHealthFile(ctx, cfg.healthSocketPath)
		if fileErr != nil {
			_ = listener.Close()

			return fileErr
		}

		listeners = append(listeners, file)

		lg.Info("health.socket_file", "path", cfg.healthSocketPath)
	}

	for _, ln := range listeners {
		tracked.run(lg, "health_shutdown", func() {
			<-ctx.Done()

			_ = ln.Close()
		})

		tracked.run(lg, "health", func() {
			serveHealth(ctx, ln, cfg.health, lg)
		})
	}

	return nil
}

// listenHealthFile replaces a socket a previous run left at path, but never
// removes anything else there.
func listenHealthFile(ctx context.Context, path string) (net.Listener, error) {
	info, err := os.Lstat(path)

	switch {
	case err == nil && info.Mode().Type() != fs.ModeSocket:
		return nil, fmt.Errorf("%w: %s", errHealthSocketTaken, path)
	case err == nil:
		err = os.Remove(path)
		if err != nil {
			return nil, fmt.Errorf("remove stale health socket: %w", err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("health socket path: %w", err)
	}

	var lc net.ListenConfig

	listener, err := lc.Listen(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen for health checks on %s: %w", path, err)
	}

	err = os.Chmod(path, healthSocketMode) //nolint:gosec // a relay in g0efilter's group must connect
	if err != nil {
		_ = listener.Close()

		return nil, fmt.Errorf("health socket mode: %w", err)
	}

	return listener, nil
}

func serveHealth(ctx context.Context, listener net.Listener, h *runtimeHealth, lg *slog.Logger) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			// A transient accept error must not silently retire the probe endpoint.
			if ctx.Err() != nil {
				return
			}

			lg.Warn("health.accept_failed", "err", err)

			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}

			continue
		}

		_ = conn.SetDeadline(time.Now().Add(healthDialTimeout))

		encodeErr := json.NewEncoder(conn).Encode(h.snapshot(time.Now()))
		if encodeErr != nil {
			lg.Warn("health.write_failed", "err", encodeErr)
		}

		_ = conn.Close()
	}
}

// HandleHealthcheck backs the container HEALTHCHECK and the Kubernetes probes, returning the exit code.
func HandleHealthcheck(args []string) (bool, int) {
	if len(args) < 2 || args[1] != "healthcheck" {
		return false, 0
	}

	ctx, cancel := context.WithTimeout(context.Background(), healthDialTimeout)
	defer cancel()

	var dialer net.Dialer

	snapshot, err := readHealth(ctx, &dialer, healthSocketName(loadConfig()))
	if err != nil || !snapshot.Ready {
		return true, 1
	}

	for _, port := range snapshot.Ports {
		proxy, dialErr := dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", port))
		if dialErr != nil {
			return true, 1
		}

		_ = proxy.Close()
	}

	return true, 0
}

// HandleStatus prints the health snapshot as JSON, including the grants file in
// force, for a tool that writes the grants file itself and runs this in the
// container to confirm it applied. It exits 1 unless the agent is ready.
func HandleStatus(args []string, stdout io.Writer) (bool, int) {
	if len(args) < 2 || args[1] != "status" {
		return false, 0
	}

	ctx, cancel := context.WithTimeout(context.Background(), healthDialTimeout)
	defer cancel()

	cfg := loadConfig()

	socket := healthSocketName(cfg)
	if cfg.healthSocketPath != "" {
		socket = cfg.healthSocketPath
	}

	var dialer net.Dialer

	snapshot, err := readHealth(ctx, &dialer, socket)
	if err != nil {
		_, _ = fmt.Fprintln(stdout, `{"ready":false,"reason":"the agent is not answering"}`)

		return true, 1
	}

	err = json.NewEncoder(stdout).Encode(snapshot)
	if err != nil || !snapshot.Ready {
		return true, 1
	}

	return true, 0
}

func readHealth(ctx context.Context, dialer *net.Dialer, socket string) (healthSnapshot, error) {
	var snapshot healthSnapshot

	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		return snapshot, fmt.Errorf("dial health socket: %w", err)
	}

	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(healthDialTimeout))

	err = json.NewDecoder(conn).Decode(&snapshot)
	if err != nil {
		return snapshot, fmt.Errorf("decode health snapshot: %w", err)
	}

	return snapshot, nil
}
