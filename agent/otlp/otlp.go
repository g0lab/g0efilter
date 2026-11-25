// Package otlp exports filter decisions as OpenTelemetry log records over
// OTLP/HTTP with JSON encoding. It is configured by the standard OTEL_*
// environment variables and has no dependencies beyond the standard library.
package otlp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/g0lab/g0efilter/agent/logging"
)

// Reasons a DropFunc is given for lost records.
const (
	ReasonQueueFull    = "queue_full"
	ReasonExportFailed = "export_failed"
	ReasonRejected     = "rejected"
)

const (
	// Defaults of the OpenTelemetry batch log record processor.
	queueSize     = 2048
	maxBatch      = 512
	flushInterval = time.Second

	defaultTimeout   = 10 * time.Second
	initialBackoff   = 500 * time.Millisecond
	maxBackoff       = 5 * time.Second
	maxResponseBytes = 64 << 10
	maxMessageBytes  = 256
	dropLogInterval  = 30 * time.Second

	attrPrefix = "g0efilter."
)

// severityNumbers places each logging.LevelName at the start of its OpenTelemetry range.
//
//nolint:gochecknoglobals // fixed lookup table
var severityNumbers = map[string]int{"TRACE": 1, "DEBUG": 5, "INFO": 9, "WARN": 13, "ERROR": 17}

var (
	errConfig      = errors.New("invalid OTLP configuration")
	errKeyValues   = errors.New("not a key=value list")
	errStatus      = errors.New("OTLP endpoint returned an error status")
	errRetryBudget = errors.New("retry would exceed the export timeout")
	// The request error would quote the endpoint, so it is replaced.
	errBuildRequest = errors.New("build request: invalid endpoint")
)

// Config is a resolved exporter configuration.
type Config struct {
	// Endpoint is the full URL log records are posted to.
	Endpoint string
	Headers  map[string]string
	Timeout  time.Duration
	Resource map[string]string
	Version  string
}

// RedactedEndpoint is the endpoint without its query, which may carry credentials.
func (c Config) RedactedEndpoint() string {
	u, err := url.Parse(c.Endpoint)
	if err != nil {
		return ""
	}

	return u.Scheme + "://" + u.Host + u.Path
}

// ConfigFromEnv resolves the exporter configuration. Export is off, and the
// Config zero, when no endpoint is set; an error means the variables are unusable.
func ConfigFromEnv(getenv func(string) string, version, hostname string) (Config, error) {
	endpoint, err := endpointFromEnv(getenv)
	if endpoint == "" || err != nil {
		return Config{}, err
	}

	if protocol := signalEnv(getenv, "PROTOCOL"); protocol != "" && protocol != "http/json" {
		return Config{}, fmt.Errorf("%w: protocol %q is not supported, only http/json", errConfig, protocol)
	}

	headers, err := parseKeyValues(signalEnv(getenv, "HEADERS"))
	if err != nil {
		return Config{}, fmt.Errorf("%w: headers: %w", errConfig, err)
	}

	timeout, err := parseTimeout(signalEnv(getenv, "TIMEOUT"))
	if err != nil {
		return Config{}, err
	}

	resource, err := resourceFromEnv(getenv, version, hostname)
	if err != nil {
		return Config{}, err
	}

	return Config{Endpoint: endpoint, Headers: headers, Timeout: timeout, Resource: resource, Version: version}, nil
}

// signalEnv reads OTEL_EXPORTER_OTLP_LOGS_<name>, falling back to OTEL_EXPORTER_OTLP_<name>.
func signalEnv(getenv func(string) string, name string) string {
	if v := strings.TrimSpace(getenv("OTEL_EXPORTER_OTLP_LOGS_" + name)); v != "" {
		return v
	}

	return strings.TrimSpace(getenv("OTEL_EXPORTER_OTLP_" + name))
}

// endpointFromEnv uses the logs endpoint as-is, or appends /v1/logs to the base
// endpoint's path so a query on it is kept.
func endpointFromEnv(getenv func(string) string) (string, error) {
	raw, appendPath := strings.TrimSpace(getenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT")), false
	if raw == "" {
		raw, appendPath = strings.TrimSpace(getenv("OTEL_EXPORTER_OTLP_ENDPOINT")), true
	}

	if raw == "" {
		return "", nil
	}

	// SECURITY: these errors are logged, so they never quote the URL, whose query
	// may carry a token.
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("%w: endpoint must be an http:// or https:// URL", errConfig)
	}

	if u.User != nil {
		return "", fmt.Errorf("%w: endpoint must not contain credentials; use OTEL_EXPORTER_OTLP_HEADERS", errConfig)
	}

	if appendPath {
		u.Path = strings.TrimRight(u.Path, "/") + "/v1/logs"
	}

	return u.String(), nil
}

func parseTimeout(raw string) (time.Duration, error) {
	if raw == "" {
		return defaultTimeout, nil
	}

	ms, err := strconv.Atoi(raw)
	if err != nil || ms <= 0 {
		return 0, fmt.Errorf("%w: timeout %q must be a positive number of milliseconds", errConfig, raw)
	}

	return time.Duration(ms) * time.Millisecond, nil
}

func resourceFromEnv(getenv func(string) string, version, hostname string) (map[string]string, error) {
	resource := map[string]string{"service.name": "g0efilter"}
	if version != "" {
		resource["service.version"] = version
	}

	if hostname != "" {
		resource["host.name"] = hostname
	}

	attrs, err := parseKeyValues(strings.TrimSpace(getenv("OTEL_RESOURCE_ATTRIBUTES")))
	if err != nil {
		return nil, fmt.Errorf("%w: OTEL_RESOURCE_ATTRIBUTES: %w", errConfig, err)
	}

	maps.Copy(resource, attrs)

	if name := strings.TrimSpace(getenv("OTEL_SERVICE_NAME")); name != "" {
		resource["service.name"] = name
	}

	return resource, nil
}

// parseKeyValues reads the `key1=value1,key2=value2` list shared by
// OTEL_EXPORTER_OTLP_HEADERS and OTEL_RESOURCE_ATTRIBUTES; values are percent-decoded.
func parseKeyValues(raw string) (map[string]string, error) {
	out := map[string]string{}
	if raw == "" {
		return out, nil
	}

	for item := range strings.SplitSeq(raw, ",") {
		key, value, found := strings.Cut(item, "=")
		key = strings.TrimSpace(key)

		if !found || key == "" {
			return nil, fmt.Errorf("%w: entry %d has no key", errKeyValues, len(out)+1)
		}

		decoded, err := url.PathUnescape(strings.TrimSpace(value))
		if err != nil {
			return nil, fmt.Errorf("%w: value for %q is not percent-encoded correctly", errKeyValues, key)
		}

		out[key] = decoded
	}

	return out, nil
}

// Record is one filter decision.
type Record struct {
	Time  time.Time
	Level slog.Level
	Event string
	Attrs map[string]any

	observed time.Time
}

// DropFunc is told how many records were lost and why.
type DropFunc func(reason string, count int)

// Exporter batches records and posts them in the background. Export never
// blocks: when the queue is full the record is dropped.
type Exporter struct {
	cfg    Config
	client *http.Client
	onDrop DropFunc

	queue    chan Record
	stop     chan struct{}
	stopOnce sync.Once
	done     chan struct{}
	ctx      context.Context //nolint:containedctx // cancels in-flight exports when Shutdown times out
	cancel   context.CancelFunc

	queueDrops atomic.Int64
}

// New starts an exporter. dial carries the SO_MARK bypass so exports are not
// filtered by the agent itself; nil uses the default dialer. Failures are
// logged through slog's default logger.
func New(
	cfg Config,
	dial func(ctx context.Context, network, addr string) (net.Conn, error),
	onDrop DropFunc,
) *Exporter {
	transport := &http.Transport{
		DialContext:         dial,
		Proxy:               nil,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     90 * time.Second,
	}

	ctx, cancel := context.WithCancel(context.Background())

	exp := &Exporter{
		cfg: cfg,
		client: &http.Client{
			Transport: transport,
			// A redirect would forward the headers, which carry credentials, to another URL.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		onDrop: onDrop,
		queue:  make(chan Record, queueSize),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
		ctx:    ctx,
		cancel: cancel,
	}

	go exp.run()

	return exp
}

// Export queues a record for the next batch.
func (e *Exporter) Export(r Record) {
	r.observed = time.Now()

	select {
	case e.queue <- r:
	default:
		e.queueDrops.Add(1)
		e.drop(ReasonQueueFull, 1)
	}
}

// Shutdown flushes queued records, waiting at most timeout.
func (e *Exporter) Shutdown(timeout time.Duration) {
	e.stopOnce.Do(func() { close(e.stop) })

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-e.done:
	case <-timer.C:
		e.cancel()
		<-e.done
		slog.Warn("otlp.shutdown_timeout", "timeout", timeout.String())
	}

	e.cancel()
}

func (e *Exporter) run() {
	defer close(e.done)

	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	batch := make([]Record, 0, maxBatch)
	lastDropLog := time.Time{}

	for {
		select {
		case r := <-e.queue:
			batch = e.add(batch, r)
		case <-ticker.C:
			batch = e.flush(batch)
			lastDropLog = e.reportQueueDrops(lastDropLog)
		case <-e.stop:
			for {
				select {
				case r := <-e.queue:
					batch = e.add(batch, r)
				default:
					e.flush(batch)

					return
				}
			}
		}
	}
}

func (e *Exporter) add(batch []Record, r Record) []Record {
	batch = append(batch, r)
	if len(batch) < maxBatch {
		return batch
	}

	return e.flush(batch)
}

func (e *Exporter) flush(batch []Record) []Record {
	if len(batch) > 0 {
		e.send(batch)
	}

	return batch[:0]
}

// reportQueueDrops logs queue overflow at most once per dropLogInterval.
func (e *Exporter) reportQueueDrops(last time.Time) time.Time {
	if time.Since(last) < dropLogInterval {
		return last
	}

	dropped := e.queueDrops.Swap(0)
	if dropped == 0 {
		return last
	}

	slog.Warn("otlp.queue_full", "dropped", dropped)

	return time.Now()
}

func (e *Exporter) drop(reason string, count int) {
	if e.onDrop != nil && count > 0 {
		e.onDrop(reason, count)
	}
}

func (e *Exporter) send(batch []Record) {
	var rejected int

	body, err := json.Marshal(newExportRequest(e.cfg, batch))
	if err == nil {
		ctx, cancel := context.WithTimeout(e.ctx, e.cfg.Timeout)
		rejected, err = e.post(ctx, body)

		cancel()
	}

	if err != nil {
		e.drop(ReasonExportFailed, len(batch))
		slog.Warn("otlp.export_failed",
			"endpoint", e.cfg.RedactedEndpoint(), "records", len(batch), "err", err)

		return
	}

	e.drop(ReasonRejected, min(rejected, len(batch)))
}

// post retries network errors and OTLP's retryable statuses, honoring Retry-After,
// until the deadline. It returns how many records an accepting endpoint rejected.
func (e *Exporter) post(ctx context.Context, body []byte) (int, error) {
	backoff := initialBackoff

	for {
		rejected, retryAfter, err := e.attempt(ctx, body)
		if err == nil {
			return rejected, nil
		}

		if retryAfter < 0 || ctx.Err() != nil {
			return 0, err
		}

		wait := retryAfter
		if wait == 0 {
			wait = jitter(backoff)
			backoff = min(backoff*2, maxBackoff)
		}

		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait {
			return 0, fmt.Errorf("%w: %w", errRetryBudget, err)
		}

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()

			return 0, err
		case <-timer.C:
		}
	}
}

// attempt posts once and returns how many records were rejected. A negative
// retryAfter means a failure is final; zero means retry after the usual backoff.
func (e *Exporter) attempt(ctx context.Context, body []byte) (int, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.cfg.Endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, -1, errBuildRequest
	}

	for k, v := range e.cfg.Headers {
		req.Header.Set(k, v)
	}

	req.Header.Set("Content-Type", "application/json")

	resp, err := e.client.Do(req)
	if err != nil {
		// url.Error quotes the full URL, query included; keep only the cause.
		if urlErr, ok := errors.AsType[*url.Error](err); ok {
			err = urlErr.Err
		}

		return 0, 0, fmt.Errorf("post: %w", err)
	}

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return rejectedRecords(respBody), 0, nil
	}

	return 0, retryDelay(resp), fmt.Errorf("%w: %d", errStatus, resp.StatusCode)
}

// retryDelay is negative for the statuses OTLP does not allow a retry of.
func retryDelay(resp *http.Response) time.Duration {
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return parseRetryAfter(resp.Header.Get("Retry-After"))
	default:
		return -1
	}
}

// partialSuccess is the part of an OTLP response that reports records the
// endpoint accepted the request for but still dropped.
type partialSuccess struct {
	PartialSuccess struct {
		RejectedLogRecords json.Number `json:"rejectedLogRecords"`
		ErrorMessage       string      `json:"errorMessage"`
	} `json:"partialSuccess"`
}

func rejectedRecords(body []byte) int {
	var resp partialSuccess

	if len(body) == 0 || json.Unmarshal(body, &resp) != nil {
		return 0
	}

	rejected, err := resp.PartialSuccess.RejectedLogRecords.Int64()
	if err != nil || rejected <= 0 {
		return 0
	}

	message := resp.PartialSuccess.ErrorMessage
	if len(message) > maxMessageBytes {
		message = message[:maxMessageBytes]
	}

	slog.Warn("otlp.records_rejected", "rejected", rejected, "message", message)

	return int(min(rejected, math.MaxInt32))
}

func parseRetryAfter(value string) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}

	seconds, err := strconv.Atoi(value)
	if err == nil {
		return time.Duration(max(seconds, 0)) * time.Second
	}

	at, err := http.ParseTime(value)
	if err != nil {
		return 0
	}

	return max(time.Until(at), 0)
}

// jitter scales d by a random factor in [0.5, 1).
func jitter(d time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(500))
	if err != nil {
		return d
	}

	return time.Duration(float64(d) * (0.5 + float64(n.Int64())/1000))
}

// The OTLP JSON encoding of ExportLogsServiceRequest. 64-bit integers are
// decimal strings and enums are integers, as the specification requires.
type exportRequest struct {
	ResourceLogs []resourceLogs `json:"resourceLogs"`
}

type resourceLogs struct {
	Resource  attributeSet `json:"resource"`
	ScopeLogs []scopeLogs  `json:"scopeLogs"`
}

type attributeSet struct {
	Attributes []keyValue `json:"attributes"`
}

type scopeLogs struct {
	Scope      scope       `json:"scope"`
	LogRecords []logRecord `json:"logRecords"`
}

type scope struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type logRecord struct {
	TimeUnixNano         string     `json:"timeUnixNano"`
	ObservedTimeUnixNano string     `json:"observedTimeUnixNano"`
	SeverityNumber       int        `json:"severityNumber"`
	SeverityText         string     `json:"severityText"`
	Body                 anyValue   `json:"body"`
	Attributes           []keyValue `json:"attributes"`
}

type keyValue struct {
	Key   string   `json:"key"`
	Value anyValue `json:"value"`
}

type anyValue struct {
	StringValue *string  `json:"stringValue,omitempty"`
	BoolValue   *bool    `json:"boolValue,omitempty"`
	IntValue    *string  `json:"intValue,omitempty"`
	DoubleValue *float64 `json:"doubleValue,omitempty"`
}

func newExportRequest(cfg Config, batch []Record) exportRequest {
	records := make([]logRecord, 0, len(batch))
	for _, r := range batch {
		text := logging.LevelName(r.Level)
		records = append(records, logRecord{
			TimeUnixNano:         unixNano(r.Time),
			ObservedTimeUnixNano: unixNano(r.observed),
			SeverityNumber:       severityNumbers[text],
			SeverityText:         text,
			Body:                 stringValue(r.Event),
			Attributes:           recordAttributes(r.Attrs),
		})
	}

	resource := make([]keyValue, 0, len(cfg.Resource))
	for _, k := range slices.Sorted(maps.Keys(cfg.Resource)) {
		resource = append(resource, keyValue{Key: k, Value: stringValue(cfg.Resource[k])})
	}

	return exportRequest{ResourceLogs: []resourceLogs{{
		Resource: attributeSet{Attributes: resource},
		ScopeLogs: []scopeLogs{{
			Scope:      scope{Name: "g0efilter", Version: cfg.Version},
			LogRecords: records,
		}},
	}}}
}

// recordAttributes mirrors DECISION_LOG_FILE: every field except the ones the
// record itself carries (time, level, event), namespaced under g0efilter.
func recordAttributes(attrs map[string]any) []keyValue {
	out := make([]keyValue, 0, len(attrs))

	for _, k := range slices.Sorted(maps.Keys(attrs)) {
		if k == "time" || k == "level" || k == "event" || attrs[k] == nil {
			continue
		}

		out = append(out, keyValue{Key: attrPrefix + k, Value: toAnyValue(attrs[k])})
	}

	return out
}

func toAnyValue(v any) anyValue {
	switch val := v.(type) {
	case string:
		return stringValue(val)
	case bool:
		return anyValue{BoolValue: &val}
	case int, int8, int16, int32, int64, uint8, uint16, uint32:
		s := fmt.Sprint(val)

		return anyValue{IntValue: &s}
	case float64:
		// JSON cannot carry NaN or infinities, and one would fail the whole batch.
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return stringValue(strconv.FormatFloat(val, 'g', -1, 64))
		}

		return anyValue{DoubleValue: &val}
	case time.Time:
		return stringValue(val.UTC().Format(time.RFC3339Nano))
	case error:
		return stringValue(val.Error())
	default:
		return stringValue(fmt.Sprint(val))
	}
}

func stringValue(s string) anyValue { return anyValue{StringValue: &s} }

func unixNano(t time.Time) string {
	if t.IsZero() {
		return "0"
	}

	return strconv.FormatInt(t.UnixNano(), 10)
}
