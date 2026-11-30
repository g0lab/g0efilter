package logging

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	colorRed      = 31
	colorGreen    = 32
	colorYellow   = 33
	colorBlue     = 34
	colorCyan     = 36
	colorDarkGray = 90
)

// console keeps zerolog's ConsoleWriter layout, which the Action and E2E harness parse:
// `<RFC3339 time> <LVL> <message> key=value...` with keys sorted.
type console struct {
	mu      sync.Mutex
	out     io.Writer
	color   bool
	failing bool
}

func newConsole(out io.Writer) *console {
	return &console{out: out, color: isTerminal(out) && os.Getenv("NO_COLOR") == ""}
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}

	info, err := f.Stat()

	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func (c *console) write(t time.Time, level slog.Level, msg string, attrs map[string]any) error {
	lvl := levelOf(level)

	var b strings.Builder

	b.WriteString(c.paint(colorDarkGray, t.Format(time.RFC3339)))
	b.WriteByte(' ')
	b.WriteString(c.paint(lvl.color, lvl.abbrev))

	if msg != "" {
		b.WriteByte(' ')
		b.WriteString(msg)
	}

	for _, key := range slices.Sorted(maps.Keys(attrs)) {
		b.WriteByte(' ')
		b.WriteString(c.paint(colorCyan, key+"="))
		b.WriteString(formatValue(attrs[key]))
	}

	b.WriteByte('\n')

	c.mu.Lock()
	defer c.mu.Unlock()

	_, err := io.WriteString(c.out, b.String())
	if err != nil {
		// slog discards handler errors, so the first of a run of failures goes to stderr.
		if !c.failing {
			_, _ = fmt.Fprintf(os.Stderr, "g0efilter: writing logs failed: %v\n", err)
		}

		c.failing = true

		return fmt.Errorf("write log line: %w", err)
	}

	c.failing = false

	return nil
}

func (c *console) paint(color int, s string) string {
	if !c.color || color == 0 {
		return s
	}

	return "\x1b[" + strconv.Itoa(color) + "m" + s + "\x1b[0m"
}

func formatValue(v any) string {
	switch val := v.(type) {
	case string:
		return quoteIfNeeded(val)
	case error:
		return quoteIfNeeded(val.Error())
	case time.Time:
		return val.Format(time.RFC3339)
	case time.Duration:
		return val.String()
	case fmt.Stringer:
		return quoteIfNeeded(val.String())
	case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return fmt.Sprint(val)
	default:
		data, err := json.Marshal(val)
		if err != nil {
			return quoteIfNeeded(fmt.Sprint(val))
		}

		return string(data)
	}
}

// SECURITY: hostnames and query names come from traffic. Quoting control, space and
// non-ASCII bytes stops a crafted value forging a log line or injecting terminal escapes.
func quoteIfNeeded(s string) string {
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e || s[i] == '"' || s[i] == '\\' {
			return strconv.Quote(s)
		}
	}

	return s
}
