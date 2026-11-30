//nolint:testpackage // drives the unexported console writer directly
package logging

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestConsoleMatchesZerologLayout(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer

	c := &console{out: &buf}
	at := time.Date(2026, 7, 26, 9, 14, 24, 0, time.UTC)

	err := c.write(at, slog.LevelInfo, "dns.allowed", map[string]any{
		"qname": "github.com", "action": "ALLOWED", "port": 443, "took": 1500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	want := "2026-07-26T09:14:24Z INF dns.allowed action=ALLOWED port=443 qname=github.com took=1.5s\n"
	if buf.String() != want {
		t.Fatalf("line = %q\nwant  %q", buf.String(), want)
	}
}

func TestConsoleLevelsAndQuoting(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer

	c := &console{out: &buf}

	_ = c.write(time.Now(), LevelTrace, "trace", nil)
	_ = c.write(time.Now(), slog.LevelError, "", map[string]any{
		"reason": "blocked by policy",
		"sni":    "evil.example\n2026-07-26T09:14:24Z INF forged",
		"err":    errBoom,
		"list":   []string{"a", "b"},
	})

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("a crafted value split the output into %d lines: %q", len(lines), buf.String())
	}

	if !strings.Contains(lines[0], " TRC trace") {
		t.Errorf("trace line = %q", lines[0])
	}

	for _, want := range []string{
		" ERR err=boom ", `list=["a","b"]`, `reason="blocked by policy"`,
		`sni="evil.example\n2026-07-26T09:14:24Z INF forged"`,
	} {
		if !strings.Contains(lines[1], want) {
			t.Errorf("error line %q lacks %q", lines[1], want)
		}
	}
}

var errBoom = errors.New("boom")

func TestConsoleColorsOnlyWhenAsked(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer

	_ = (&console{out: &buf, color: true}).write(time.Now(), slog.LevelWarn, "w", map[string]any{"k": "v"})

	if !strings.Contains(buf.String(), "\x1b[33mWRN\x1b[0m") {
		t.Fatalf("colored line = %q", buf.String())
	}

	if newConsole(&bytes.Buffer{}).color {
		t.Fatal("a buffer is not a terminal and must not be colored")
	}
}
