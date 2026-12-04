package alerting

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	discordMaxRetries        = 5
	discordTransportRetries  = 3
	discordBaseBackoff       = time.Second
	discordMaxBackoff        = 64 * time.Second
	discordMaxRetryTime      = 5 * time.Minute
	discordServerErrorStatus = 500
)

var (
	errDiscordMaxRetries  = errors.New("discord did not accept the message within the retries")
	errDiscordRateLimited = errors.New("discord asked to wait past the send deadline")
)

//nolint:tagliatelle // Discord's own field names
type discordCreated struct {
	ChannelID string `json:"channel_id"`
}

//nolint:tagliatelle // Discord's own field names
type discordErrorBody struct {
	RetryAfter *float64 `json:"retry_after"`
	Code       *int     `json:"code"`
	Message    string   `json:"message"`
}

// post retries rate limits and server errors as shoutrrr did, reporting whether Discord
// may have posted the message, so a retried part never pings or creates a thread twice.
func (d *discordService) post(ctx context.Context, postURL string, body []byte, created *discordCreated) (bool, error) {
	start := time.Now()
	mayHaveCreated := false

	for attempt := 0; attempt <= discordMaxRetries; attempt++ {
		if time.Since(start) > discordMaxRetryTime {
			return mayHaveCreated, errDiscordMaxRetries
		}

		got, err := d.attempt(ctx, postURL, body)
		if err != nil {
			return mayHaveCreated || !isDialError(err), err
		}

		retry, serverError, err := discordOutcome(ctx, got, attempt, start)
		mayHaveCreated = mayHaveCreated || serverError

		switch {
		case err != nil:
			return mayHaveCreated, err
		case retry:
			continue
		case created != nil && unmarshalJSON(got.body, created) != nil:
			*created = discordCreated{}
		}

		return true, nil
	}

	return mayHaveCreated, errDiscordMaxRetries
}

// discordOutcome decides on one reply: retry it after a wait, accept it, or fail.
// created reports a server error that may still have posted the message.
func discordOutcome(ctx context.Context, got reply, attempt int, start time.Time) (bool, bool, error) {
	switch {
	case got.code == http.StatusTooManyRequests:
		if attempt >= discordMaxRetries {
			return false, false, errDiscordMaxRetries
		}

		return true, false, waitWithin(ctx, discordRateLimitWait(got, attempt), start)
	case got.code >= discordServerErrorStatus:
		created := got.code != http.StatusBadGateway
		if attempt >= discordMaxRetries {
			return false, created, errDiscordMaxRetries
		}

		return true, created, waitWithin(ctx, discordBackoff(attempt), start)
	case got.code != http.StatusNoContent && got.code != http.StatusOK:
		return false, false, discordStatusError(got)
	default:
		return false, false, nil
	}
}

// attempt sends once, retrying only a failed dial, which never reached Discord.
func (d *discordService) attempt(ctx context.Context, postURL string, body []byte) (reply, error) {
	var lastErr error

	for retry := 0; retry <= discordTransportRetries; retry++ {
		if retry > 0 {
			err := sleepContext(ctx, discordBackoff(retry-1))
			if err != nil {
				return reply{}, err
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, postURL, bytes.NewReader(body))
		if err != nil {
			return reply{}, fmt.Errorf("create request: %w", redactURLError(err))
		}

		req.Header.Set("Content-Type", contentTypeJSON)
		req.Header.Set("User-Agent", userAgent)

		got, err := do(d.client, req)
		if got.code != 0 {
			return got, nil
		}

		lastErr = err
		if !isDialError(err) {
			break
		}
	}

	return reply{}, lastErr
}

func isDialError(err error) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}

	var opErr *net.OpError

	return errors.As(err, &opErr) && opErr.Op == "dial"
}

func discordBackoff(attempt int) time.Duration {
	return time.Duration(math.Min(math.Pow(2, float64(attempt))*float64(discordBaseBackoff), float64(discordMaxBackoff)))
}

// discordRateLimitWait reads Retry-After, then the body's retry_after, then backs off.
func discordRateLimitWait(got reply, attempt int) time.Duration {
	if wait, ok := retryAfter(got.header.Get("Retry-After")); ok {
		return wait
	}

	var parsed discordErrorBody
	if unmarshalJSON(got.body, &parsed) == nil && parsed.RetryAfter != nil {
		if wait, ok := secondsDuration(*parsed.RetryAfter); ok {
			return wait
		}
	}

	return discordBackoff(attempt)
}

// retryAfter reads whole seconds or an HTTP date.
func retryAfter(value string) (time.Duration, bool) {
	if value == "" {
		return 0, false
	}

	if strings.Trim(value, "0123456789") == "" {
		seconds, _ := strconv.ParseInt(value, 10, 64) // Digits fail only on overflow, which waits longest.

		return secondsDuration(float64(seconds))
	}

	date, err := http.ParseTime(value)
	if err != nil {
		return 0, false
	}

	return max(time.Until(date), 0), true
}

func secondsDuration(seconds float64) (time.Duration, bool) {
	if !(seconds >= 0) {
		return 0, false
	}

	if seconds >= float64(math.MaxInt64/time.Second) {
		return math.MaxInt64, true
	}

	return time.Duration(seconds * float64(time.Second)), true
}

// waitWithin refuses a wait that would pass the retry window or the send deadline.
func waitWithin(ctx context.Context, wait time.Duration, start time.Time) error {
	if ctx.Err() != nil {
		return fmt.Errorf("before wait: %w", ctx.Err())
	}

	if wait > discordMaxRetryTime-time.Since(start) {
		return fmt.Errorf("%w: %v", errDiscordRateLimited, wait)
	}

	if deadline, ok := ctx.Deadline(); ok && wait > time.Until(deadline) {
		return fmt.Errorf("%w: %v", errDiscordRateLimited, wait)
	}

	return sleepContext(ctx, wait)
}

func sleepContext(ctx context.Context, wait time.Duration) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return fmt.Errorf("waiting: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}

// discordStatusError reports Discord's reason, made printable and cut short.
func discordStatusError(got reply) error {
	var parsed discordErrorBody
	if unmarshalJSON(got.body, &parsed) != nil || parsed.Message == "" {
		return fmt.Errorf("%w: %s", errUnexpectedStatus, got.status)
	}

	printable := strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}

		return ' '
	}, parsed.Message)

	reason := ellipsis(strings.Join(strings.Fields(printable), " "), maxReason)
	if parsed.Code != nil {
		reason += fmt.Sprintf(" (code %d)", *parsed.Code)
	}

	return fmt.Errorf("%w: %s: %q", errUnexpectedStatus, got.status, reason)
}
