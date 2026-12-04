// Package telemetry is the agent's logging hook: it counts verdicts, raises
// alerts and Kubernetes Events for denials, and exports decisions over OTLP.
package telemetry

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"github.com/g0lab/g0efilter/agent/actions"
	"github.com/g0lab/g0efilter/agent/alerting"
	"github.com/g0lab/g0efilter/agent/kubeevents"
	"github.com/g0lab/g0efilter/agent/logging"
	"github.com/g0lab/g0efilter/agent/metrics"
	"github.com/g0lab/g0efilter/agent/netutil"
	"github.com/g0lab/g0efilter/agent/otlp"
	"github.com/g0lab/g0efilter/agent/recovery"
)

const (
	keyComponent       = "component"
	keyDestinationPort = "destination_port"

	exportDialTimeout = 10 * time.Second
)

// Shipper implements logging.Hook.
type Shipper struct {
	exporter  *otlp.Exporter
	notifier  *alerting.Notifier
	kubeevent *kubeevents.Recorder
	metrics   *metrics.Metrics
}

// NewFromEnv builds the hook: it alerts when NOTIFICATION_URLS is set, records
// Kubernetes Events when KUBE_EVENTS is, counts verdicts when METRICS_ADDR is,
// and exports decisions when export has an endpoint. A nil hook means none are
// configured. The returned registry is nil unless metrics are enabled.
//
//nolint:ireturn // deliberate seam: a nil Hook means terminal-only logging.
func NewFromEnv(out io.Writer, level slog.Level, export otlp.Config) (logging.Hook, *metrics.Metrics) {
	notifier := alerting.NewNotifier()
	recorder := kubeevents.NewFromEnv(slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: level})))

	var registry *metrics.Metrics
	if strings.TrimSpace(os.Getenv("METRICS_ADDR")) != "" {
		registry = metrics.New()
	}

	var exporter *otlp.Exporter
	if export.Endpoint != "" {
		// SO_MARK bypass so the export is not filtered like client traffic.
		exporter = otlp.New(export, netutil.MarkedDialer(exportDialTimeout).DialContext, registry.RecordOTLPDrop)
	}

	if exporter == nil && notifier == nil && recorder == nil && registry == nil {
		return nil, nil
	}

	return &Shipper{exporter: exporter, notifier: notifier, kubeevent: recorder, metrics: registry}, registry
}

// Handle counts, alerts on and exports the record as configured.
func (s *Shipper) Handle(
	ctx context.Context, recordTime time.Time, level slog.Level, msg string, attrs map[string]any,
) {
	if msg == recovery.PanicMessage {
		s.metrics.RecordPanic(extractStringAttr(attrs, keyComponent))

		return
	}

	act := actions.Of(attrs)
	if act != "" && act != actions.ActionPolicy {
		s.metrics.RecordConnection(extractStringAttr(attrs, keyComponent), act)
	}

	if s.exporter != nil && actions.IsDecision(act) && !actions.IsAllowlistedIP(attrs) {
		s.exporter.Export(otlp.Record{Time: recordTime, Level: level, Event: msg, Attrs: attrs})
	}

	if !shouldAlert(attrs) {
		return
	}

	s.metrics.RecordDenial(extractStringAttr(attrs, keyComponent), blockReason(attrs))

	if s.notifier != nil {
		handleBlockedAlert(ctx, s.notifier, attrs)
	}

	s.kubeevent.RecordBlock(ctx, kubeevents.Denial{
		Component:   extractStringAttr(attrs, keyComponent),
		Destination: buildDestinationString(attrs),
		Reason:      blockReason(attrs),
		SourceIP:    extractStringAttr(attrs, "source_ip"),
	})
}

// RecordPolicyError reports a rejected policy reload as a Kubernetes Event.
func (s *Shipper) RecordPolicyError(ctx context.Context, cause error) {
	if s == nil {
		return
	}

	s.kubeevent.RecordPolicyError(ctx, cause)
}

// Stop flushes the OTLP export.
func (s *Shipper) Stop(timeout time.Duration) {
	if s.exporter != nil {
		s.exporter.Shutdown(timeout)
	}
}

// shouldAlert reports whether a record is an enforcement event that warrants a
// notification. Producers mark these with alert=true.
func shouldAlert(attrs map[string]any) bool {
	alert, _ := attrs[actions.KeyAlert].(bool)

	return alert
}

// handleBlockedAlert builds and sends a notification for an alert-flagged event.
func handleBlockedAlert(ctx context.Context, notifier *alerting.Notifier, attrs map[string]any) {
	info := alerting.BlockedConnectionInfo{
		SourceIP:        extractStringAttr(attrs, "source_ip"),
		SourcePort:      extractStringAttr(attrs, "source_port"),
		DestinationIP:   extractStringAttr(attrs, "destination_ip"),
		DestinationPort: extractStringAttr(attrs, keyDestinationPort),
		Destination:     buildDestinationString(attrs),
		Protocol:        extractStringAttr(attrs, "protocol"),
		Component:       extractStringAttr(attrs, keyComponent),
		Reason:          blockReason(attrs),
	}

	if info.Component == "" {
		info.Component = "filter"
	}

	notifier.NotifyBlock(ctx, info)
}

// blockReason prefers an explicit reason, then a note, then a generic fallback.
func blockReason(attrs map[string]any) string {
	if reason := extractStringAttr(attrs, "reason"); reason != "" {
		return reason
	}

	if note := extractStringAttr(attrs, "note"); note != "" {
		return note
	}

	return "blocked by policy"
}

func extractStringAttr(attrs map[string]any, key string) string {
	if v, ok := attrs[key]; ok && v != nil {
		return fmt.Sprint(v)
	}

	return ""
}

func buildDestinationString(attrs map[string]any) string {
	for _, key := range []string{"https", "http_host", "host", "qname", "dst"} {
		if v := extractStringAttr(attrs, key); v != "" {
			return v
		}
	}

	destIP := extractStringAttr(attrs, "destination_ip")
	if destIP == "" {
		return "unknown destination"
	}

	if destPort := extractStringAttr(attrs, keyDestinationPort); destPort != "" {
		return net.JoinHostPort(destIP, destPort)
	}

	return destIP
}
