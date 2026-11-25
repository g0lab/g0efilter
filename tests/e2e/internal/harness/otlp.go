package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// otlpSinkLog is where testdata/notify-sink/otlp appends one "METHOD PATH BODY" line per request.
const otlpSinkLog = "/tmp/otlp.txt"

// otlpLogsPath is what OTLP/HTTP appends to OTEL_EXPORTER_OTLP_ENDPOINT for log records.
const otlpLogsPath = "/v1/logs"

var errUnexpectedExport = errors.New("unexpected OTLP export request")

// OTLPRecord is one exported log record. Attributes holds the string-valued ones.
type OTLPRecord struct {
	Body       string
	Attributes map[string]string
}

// Mentions reports whether any attribute value contains s.
func (r OTLPRecord) Mentions(s string) bool {
	for _, v := range r.Attributes {
		if strings.Contains(v, s) {
			return true
		}
	}

	return false
}

// OTLPLogMark records how many export requests the sink has received so far.
func (s *Stack) OTLPLogMark(t *testing.T) LogMark {
	t.Helper()

	return LogMark{LineCount: len(s.otlpRequests(t))}
}

// WaitForOTLPRecord waits for a record the sink received after mark to match.
// Every request since mark must be a POST of OTLP JSON to /v1/logs.
func (s *Stack) WaitForOTLPRecord(
	t *testing.T, mark LogMark, match func(OTLPRecord) bool, timeout time.Duration,
) OTLPRecord {
	t.Helper()

	var found OTLPRecord

	Eventually(t, timeout, 500*time.Millisecond, func() (bool, string) {
		requests := s.otlpRequests(t)
		if mark.LineCount >= len(requests) {
			return false, "no OTLP export request since the mark"
		}

		var seen []string

		for _, line := range requests[mark.LineCount:] {
			records, err := parseOTLPRequest(line)
			if err != nil {
				return false, err.Error()
			}

			for _, record := range records {
				if match(record) {
					found = record

					return true, ""
				}

				seen = append(seen, record.Body+"("+record.Attributes["g0efilter.action"]+")")
			}
		}

		return false, "no matching record among " + strconv.Itoa(len(seen)) +
			" exported; last: " + strings.Join(lastN(seen, 3), ", ")
	})

	return found
}

func (s *Stack) otlpRequests(t *testing.T) []string {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res := Exec(ctx, s.NotifySink, "cat", otlpSinkLog)
	if res.ExitCode != 0 {
		return nil
	}

	text := strings.TrimRight(res.Output, "\n")
	if text == "" {
		return nil
	}

	return strings.Split(text, "\n")
}

// otlpExportRequest is the part of an OTLP JSON ExportLogsServiceRequest the tests read.
type otlpExportRequest struct {
	ResourceLogs []struct {
		ScopeLogs []struct {
			LogRecords []struct {
				Body       otlpValue `json:"body"`
				Attributes []struct {
					Key   string    `json:"key"`
					Value otlpValue `json:"value"`
				} `json:"attributes"`
			} `json:"logRecords"`
		} `json:"scopeLogs"`
	} `json:"resourceLogs"`
}

type otlpValue struct {
	StringValue *string `json:"stringValue"`
}

func parseOTLPRequest(line string) ([]OTLPRecord, error) {
	method, rest, _ := strings.Cut(line, " ")
	path, body, _ := strings.Cut(rest, " ")

	if method != http.MethodPost || path != otlpLogsPath {
		return nil, fmt.Errorf("%w: %s %s", errUnexpectedExport, method, path)
	}

	var req otlpExportRequest

	err := json.Unmarshal([]byte(body), &req)
	if err != nil {
		return nil, fmt.Errorf("%w: body is not OTLP JSON: %w", errUnexpectedExport, err)
	}

	var records []OTLPRecord

	for _, resource := range req.ResourceLogs {
		for _, scope := range resource.ScopeLogs {
			for _, lr := range scope.LogRecords {
				record := OTLPRecord{Body: "", Attributes: map[string]string{}}
				if lr.Body.StringValue != nil {
					record.Body = *lr.Body.StringValue
				}

				for _, attr := range lr.Attributes {
					if attr.Value.StringValue != nil {
						record.Attributes[attr.Key] = *attr.Value.StringValue
					}
				}

				records = append(records, record)
			}
		}
	}

	return records, nil
}
