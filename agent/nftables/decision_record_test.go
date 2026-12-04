//nolint:testpackage // drives the unexported nflog event writer
package nftables

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"

	"github.com/g0lab/g0efilter/agent/actions"
	"github.com/g0lab/g0efilter/agent/internal/doccheck"
	"github.com/g0lab/g0efilter/agent/logging"
)

//nolint:paralleltest // sets the process-wide installed mode
func TestAnNflogDecisionRecordCarriesTheDocumentedFields(t *testing.T) {
	appliedMode.Store(actions.ModeDNSStrict)

	var buf bytes.Buffer

	lg := setupLogger(logging.New("INFO", io.Discard, logging.WithDecisionWriter(&buf)))
	processActionEvent(lg, actions.ActionBlocked, "flow-1", PacketInfo{
		Protocol: "TCP", SourceIP: "10.0.0.5", SourcePort: 40000, DestinationIP: "192.0.2.20", DestinationPort: 443,
	}, 60)

	var rec map[string]any

	err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec)
	if err != nil {
		t.Fatalf("decode decision record %q: %v", buf.String(), err)
	}

	fields, err := doccheck.DecisionFields("nflog")
	if err != nil {
		t.Fatal(err)
	}

	for _, field := range fields {
		if _, ok := rec[field]; !ok {
			t.Errorf("nflog record lacks documented field %q: %v", field, rec)
		}
	}

	if rec["mode"] != actions.ModeDNSStrict {
		t.Errorf("mode = %v, want the installed ruleset's %s", rec["mode"], actions.ModeDNSStrict)
	}
}
