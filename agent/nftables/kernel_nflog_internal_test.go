//nolint:paralleltest // every kernel test owns the namespace's whole ruleset
package nftables

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"os/exec"
	"testing"
	"time"
)

const nflogTestTable = `table inet g0efilter_nflog_test {
	chain out {
		type filter hook output priority 0; policy accept;
		ip daddr 192.0.2.77 udp dport 9 log prefix "blocked" group 0 drop
	}
}
`

// nflogEvents collects the stream's nflog.event records.
type nflogEvents chan map[string]any

func (c nflogEvents) Write(p []byte) (int, error) {
	var record map[string]any

	if json.Unmarshal(p, &record) == nil && record["msg"] == "nflog.event" {
		select {
		case c <- record:
		default:
		}
	}

	return len(p), nil
}

// The second round binds group 0 again, which only works if the first released it.
func TestKernelNflogReportsAPacketThatHitsALogRule(t *testing.T) {
	requireKernel(t)

	nftCLI(t, atomicReplacePreamble+nflogTestTable, "-f", "-")
	t.Cleanup(func() {
		// t.Context is already canceled when cleanups run.
		_ = exec.Command("nft", "delete", "table", "inet", "g0efilter_nflog_test").Run() //nolint:noctx // see above
	})

	copyRange, _ := parseNflogConfig()

	for round := range 2 {
		events := make(nflogEvents, 16)
		lg := slog.New(slog.NewJSONHandler(events, &slog.HandlerOptions{Level: slog.LevelDebug}))

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)

		go func() { done <- StreamNfLogWithLogger(ctx, lg) }()

		event := awaitNflogEvent(t, events, done, int(copyRange)+100)

		cancel()

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("round %d: the stream ended with %v after cancel, want nil", round, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: the stream did not stop after cancel", round)
		}

		want := map[string]any{
			"action": "BLOCKED", "protocol": "UDP", "destination_ip": "192.0.2.77",
			"destination_port": float64(9), "payload_len": float64(copyRange),
		}
		for field, value := range want {
			if event[field] != value {
				t.Errorf("round %d: %s = %v, want %v in %v", round, field, event[field], value, event)
			}
		}
	}
}

// awaitNflogEvent sends datagrams of size bytes until one is reported, since the
// stream binds its group concurrently with the first send.
func awaitNflogEvent(t *testing.T, events nflogEvents, done <-chan error, size int) map[string]any {
	t.Helper()

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "udp4", "192.0.2.77:9")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	defer func() { _ = conn.Close() }()

	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()

	deadline := time.After(15 * time.Second)

	for {
		// The rule drops the datagram, so the write itself may fail.
		_, _ = conn.Write(make([]byte, size))

		select {
		case event := <-events:
			return event
		case err := <-done:
			t.Fatalf("the stream ended before reporting a packet: %v", err)
		case <-deadline:
			t.Fatal("no nflog.event for a packet that hit the log rule")
		case <-tick.C:
		}
	}
}
