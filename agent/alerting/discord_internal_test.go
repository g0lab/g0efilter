package alerting

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"
)

func discordAlert(lines int) string {
	var alert strings.Builder

	for i := range lines {
		alert.WriteString(strings.Repeat(string(rune('a'+i%26)), 300) + "\n")
	}

	return alert.String()
}

// A long alert goes out in requests Discord accepts: at most ten embeds and 6000
// characters each, with the title on every one.
func TestDiscordSplitsALongAlertIntoRequestsDiscordAccepts(t *testing.T) {
	t.Parallel()

	got := captureSend(t, "discord://t@123", "Title", discordAlert(30))
	if len(got) < 2 {
		t.Fatalf("sent %d requests, want the alert split", len(got))
	}

	embeds := 0

	for _, req := range got {
		var payload discordPayload

		err := json.Unmarshal([]byte(req.body), &payload)
		if err != nil {
			t.Fatalf("payload: %v", err)
		}

		size := 0
		for _, embed := range payload.Embeds {
			size += embedLength(embed)
		}

		if len(payload.Embeds) > discordMaxEmbeds || size > discordTotalSize || payload.Embeds[0].Title != "Title" {
			t.Errorf("request with %d embeds, %d characters, title %q", len(payload.Embeds), size, payload.Embeds[0].Title)
		}

		embeds += len(payload.Embeds)
	}

	if embeds != 30 {
		t.Errorf("sent %d embeds, want one per line", embeds)
	}
}

func TestDiscordWithoutSplitLinesBreaksAtASpace(t *testing.T) {
	t.Parallel()

	alert := strings.Repeat("word ", 500)
	got := captureSend(t, "discord://t@123?splitLines=no", "", alert)

	var payload discordPayload

	err := json.Unmarshal([]byte(got[0].body), &payload)
	if err != nil {
		t.Fatalf("payload: %v", err)
	}

	first := payload.Embeds[0].Content
	if utf8.RuneCountInString(first) > discordChunkSize || strings.HasSuffix(first, "wor") {
		t.Errorf("first chunk has %d runes and ends %q, want at most 2000 ending on a word",
			utf8.RuneCountInString(first), first[len(first)-5:])
	}
}

// The first request creates the thread and pings; the rest follow into the thread
// Discord reports, without pinging again.
func TestDiscordFollowsTheThreadItCreated(t *testing.T) {
	t.Parallel()

	transport := &captureTransport{reply: func(*http.Request) (int, string) {
		return http.StatusOK, `{"channel_id":"777"}`
	}}

	client := &http.Client{Transport: transport}

	s, err := newSender([]string{"discord://t@123?thread_name=Alerts&mentions=here"}, client, nil)
	if err != nil {
		t.Fatalf("newSender: %v", err)
	}

	err = s.send(t.Context(), "Title", discordAlert(30))
	if err != nil {
		t.Fatalf("send: %v", err)
	}

	got := transport.captured()
	if !strings.Contains(got[0].body, `"thread_name":"Alerts"`) || !strings.Contains(got[0].body, "@here") {
		t.Errorf("first request %s, want the thread name and the ping", got[0].body)
	}

	for _, req := range got[1:] {
		if !strings.Contains(req.url, "thread_id=777") || strings.Contains(req.body, "thread_name") ||
			strings.Contains(req.body, "@here") {
			t.Errorf("later request %s %s, want it in thread 777 without a name or ping", req.url, req.body)
		}
	}
}

func TestDiscordWaitsOutARateLimit(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32

	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			res := cannedResponse(req, http.StatusTooManyRequests, `{"retry_after":0.01}`)
			res.Header.Set("Retry-After", "0")

			return res, nil
		}

		return cannedResponse(req, http.StatusNoContent, ""), nil
	})}

	s, err := newSender([]string{"discord://t@123"}, client, nil)
	if err != nil {
		t.Fatalf("newSender: %v", err)
	}

	err = s.send(t.Context(), "T", "m")
	if err != nil || calls.Load() != 2 {
		t.Fatalf("send = %v after %d calls, want success on the retry", err, calls.Load())
	}
}

func TestDiscordGivesUpOnARateLimitPastTheDeadline(t *testing.T) {
	t.Parallel()

	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		res := cannedResponse(req, http.StatusTooManyRequests, "")
		res.Header.Set("Retry-After", "3600")

		return res, nil
	})}

	s, err := newSender([]string{"discord://t@123"}, client, nil)
	if err != nil {
		t.Fatalf("newSender: %v", err)
	}

	err = s.send(t.Context(), "T", "m")
	if !errors.Is(err, errDiscordRateLimited) {
		t.Fatalf("send = %v, want errDiscordRateLimited without waiting an hour", err)
	}
}

func TestDiscordReportsItsReasonPrintably(t *testing.T) {
	t.Parallel()

	transport := &captureTransport{reply: func(*http.Request) (int, string) {
		return http.StatusBadRequest, `{"message":"Invalid\nForm\u0007Body","code":50035}`
	}}

	s, err := newSender([]string{"discord://t@123"}, &http.Client{Transport: transport}, nil)
	if err != nil {
		t.Fatalf("newSender: %v", err)
	}

	err = s.send(t.Context(), "T", "m")
	if err == nil || !strings.Contains(err.Error(), "Invalid Form Body (code 50035)") {
		t.Fatalf("send = %v, want the reason made printable", err)
	}
}

func cannedResponse(req *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}
