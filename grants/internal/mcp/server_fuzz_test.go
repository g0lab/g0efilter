package mcp_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/mcp"
)

// Every line an agent sends must yield, at most, valid JSON-RPC replies on
// stdout: anything else corrupts the transport.
func FuzzServeLine(f *testing.F) {
	for _, seed := range []string{
		initialize("2025-06-18"), `{"jsonrpc":"2.0","id":1,"method":"ping"}`, `[]`, `[1,2]`, `{`, `null`,
		callRequest(`{"host":"a.example","reason":"x"}`), `{"jsonrpc":"2.0","id":{},"method":"x"}`,
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, line string) {
		var out bytes.Buffer

		srv := mcp.New(&fakeRelay{}, time.Millisecond, "fuzz", slog.New(slog.DiscardHandler))
		input := initialize("2025-06-18") + "\n" + strings.ReplaceAll(line, "\n", " ") + "\n"

		err := srv.Serve(t.Context(), strings.NewReader(input), &out)
		if err != nil {
			return
		}

		for reply := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
			if !json.Valid([]byte(reply)) {
				t.Fatalf("invalid JSON on stdout for %q: %q", line, reply)
			}
		}
	})
}
