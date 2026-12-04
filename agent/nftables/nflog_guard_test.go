//nolint:testpackage // Need access to internal implementation details
package nftables

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/g0lab/g0efilter/agent/recovery"
)

func TestGuardNflogHookContainsPanic(t *testing.T) {
	t.Parallel()

	buf := &bytes.Buffer{}
	lg := slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	hook := guardNflogHook(lg, func(nflogPacket) {
		panic("malformed packet")
	})

	hook(nflogPacket{})

	if !strings.Contains(buf.String(), recovery.PanicMessage) {
		t.Errorf("panic in the nflog hook was not contained: %q", buf.String())
	}

	if !strings.Contains(buf.String(), `"component":"nflog"`) {
		t.Errorf("panic was not attributed to nflog: %q", buf.String())
	}
}
