// Package logging builds the agent's slog logger. Records go to the terminal
// (or LOG_FILE) in zerolog's console format; enforcement decisions can also be
// written to a JSON Lines file (DECISION_LOG_FILE), and an optional Hook sees
// every record.
package logging

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/g0lab/g0efilter/agent/actions"
)

// LevelTrace is below slog.LevelDebug.
const LevelTrace slog.Level = -8

//nolint:gochecknoglobals // Shutdown stops what the most recent New registered.
var (
	registeredMu       sync.Mutex
	registeredHook     Hook
	registeredRecorder *decisionRecorder
)

// Hook observes every log record for side effects beyond the terminal, such as
// alerts and decision export. A nil hook means terminal only.
type Hook interface {
	Handle(ctx context.Context, recordTime time.Time, level slog.Level, msg string, attrs map[string]any)
	Stop(timeout time.Duration)
}

// Option configures the logger.
type Option func(*options)

type options struct {
	hook           Hook
	decisionWriter io.Writer
}

// WithHook attaches a Hook that receives every record. Passing a nil hook is a
// no-op (terminal-only logging).
func WithHook(h Hook) Option {
	return func(o *options) { o.hook = h }
}

// WithDecisionWriter writes enforcement decisions as JSON Lines. It is mainly
// useful to embedders and tests; DECISION_LOG_FILE configures the same output.
func WithDecisionWriter(w io.Writer) Option {
	return func(o *options) { o.decisionWriter = w }
}

// ParseLevel maps a level name to its slog.Level (default INFO).
func ParseLevel(s string) slog.Level {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "TRACE":
		return LevelTrace
	case "DEBUG":
		return slog.LevelDebug
	case "WARN", "WARNING":
		return slog.LevelWarn
	case "ERROR":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

type levelInfo struct {
	name   string
	abbrev string
	color  int
}

// levelOf groups a level with the named level at or below it.
func levelOf(l slog.Level) levelInfo {
	switch {
	case l < slog.LevelDebug:
		return levelInfo{"TRACE", "TRC", colorBlue}
	case l < slog.LevelInfo:
		return levelInfo{"DEBUG", "DBG", 0}
	case l < slog.LevelWarn:
		return levelInfo{"INFO", "INF", colorGreen}
	case l < slog.LevelError:
		return levelInfo{"WARN", "WRN", colorYellow}
	default:
		return levelInfo{"ERROR", "ERR", colorRed}
	}
}

// LevelName names the range l falls in: TRACE, DEBUG, INFO, WARN or ERROR.
func LevelName(l slog.Level) string {
	return levelOf(l).name
}

// New builds a logger at level (LOG_LEVEL when empty). Terminal output goes to
// out, or to a size-rotated LOG_FILE when that is set.
func New(level string, out io.Writer, opts ...Option) *slog.Logger {
	var cfg options
	for _, o := range opts {
		o(&cfg)
	}

	if strings.TrimSpace(level) == "" {
		level = os.Getenv("LOG_LEVEL")
	}

	if path := strings.TrimSpace(os.Getenv("LOG_FILE")); path != "" {
		out = newRotatingFile(path)
	}

	recorder := newDecisionRecorder(cfg.decisionWriter)

	registeredMu.Lock()
	if cfg.hook != nil {
		registeredHook = cfg.hook
	}

	previous := registeredRecorder
	registeredRecorder = recorder
	registeredMu.Unlock()

	previous.close()

	return slog.New(&handler{
		console:   newConsole(out),
		termLevel: ParseLevel(level),
		hook:      cfg.hook,
		recorder:  recorder,
	})
}

// Shutdown stops the registered hook, waiting up to timeout, and closes the
// decision log.
func Shutdown(timeout time.Duration) {
	registeredMu.Lock()
	hook := registeredHook
	recorder := registeredRecorder
	registeredMu.Unlock()

	if hook != nil {
		hook.Stop(timeout)
	}

	recorder.close()
}

type handler struct {
	console   *console
	termLevel slog.Level
	hook      Hook
	recorder  *decisionRecorder
	attrs     []slog.Attr // from WithAttrs, for the hook and the decision log
}

func (h *handler) Enabled(_ context.Context, l slog.Level) bool {
	// The hook and the decision log need records below the terminal level too.
	return l >= h.termLevel || h.hook != nil || h.recorder != nil
}

func (h *handler) Handle(ctx context.Context, record slog.Record) error {
	attrs := make(map[string]any, len(h.attrs)+record.NumAttrs())
	for _, a := range h.attrs {
		attrs[a.Key] = a.Value.Resolve().Any()
	}

	record.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Resolve().Any()

		return true
	})

	termLevel := record.Level
	if actions.IsAllowlistedIP(attrs) {
		termLevel = slog.LevelDebug
	}

	var errs []error

	if termLevel >= h.termLevel {
		errs = append(errs, h.console.write(record.Time, termLevel, record.Message, attrs))
	}

	if h.hook != nil {
		h.hook.Handle(ctx, record.Time, record.Level, record.Message, attrs)
	}

	if h.recorder != nil {
		err := h.recorder.record(record.Time, record.Level, record.Message, attrs)
		if err != nil {
			// slog discards handler errors, so a lost decision is reported on the terminal.
			failure := map[string]any{"err": err}
			errs = append(errs, err, h.console.write(time.Now(), slog.LevelError, "decision_log.write_failed", failure))
		}
	}

	return errors.Join(errs...)
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clone := *h
	clone.attrs = append(slices.Clip(h.attrs), attrs...)

	return &clone
}

// WithGroup is a no-op: the agent does not group attributes, and flat keys keep
// the hook and decision log fields stable.
func (h *handler) WithGroup(string) slog.Handler {
	return h
}

type decisionRecorder struct {
	mu     sync.Mutex
	writer io.Writer
	closer io.Closer
}

func newDecisionRecorder(writer io.Writer) *decisionRecorder {
	if writer != nil {
		return &decisionRecorder{writer: writer}
	}

	path := strings.TrimSpace(os.Getenv("DECISION_LOG_FILE"))
	if path == "" {
		return nil
	}

	file := newRotatingFile(path)

	return &decisionRecorder{writer: file, closer: file}
}

func (d *decisionRecorder) record(recordTime time.Time, level slog.Level, msg string, attrs map[string]any) error {
	if !actions.IsDecision(actions.Of(attrs)) {
		return nil
	}

	event := make(map[string]any, len(attrs)+3)

	for key, value := range attrs {
		if err, ok := value.(error); ok {
			value = err.Error() // an error value would otherwise encode as {}
		}

		event[key] = value
	}

	event["time"] = recordTime.UTC().Format(time.RFC3339Nano)
	event["level"] = LevelName(level)
	event["event"] = msg

	line, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode decision record: %w", err)
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	written, err := d.writer.Write(append(line, '\n'))
	if err != nil {
		return fmt.Errorf("write decision record: %w", err)
	}

	// A caller's writer may report a short write as success, truncating the record.
	if written != len(line)+1 {
		return fmt.Errorf("write decision record: %w", io.ErrShortWrite)
	}

	return nil
}

func (d *decisionRecorder) close() {
	if d == nil || d.closer == nil {
		return
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	_ = d.closer.Close()
}
