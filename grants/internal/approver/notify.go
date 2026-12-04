package approver

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/g0lab/g0efilter/agent/alerting"
	"github.com/g0lab/g0efilter/grants/internal/wire"
)

// CloudEvents types, under one reverse-DNS prefix.
const (
	EventRequestCreated  = "com.g0lab.g0efilter.grants.request.created"
	EventRequestApproved = "com.g0lab.g0efilter.grants.request.approved"
	EventRequestDenied   = "com.g0lab.g0efilter.grants.request.denied"
	EventRequestExpired  = "com.g0lab.g0efilter.grants.request.expired"
	EventGrantRevoked    = "com.g0lab.g0efilter.grants.grant.revoked"
)

const (
	notifyQueue     = 256
	deliverTimeout  = 10 * time.Second
	deliverAttempts = 4
	firstBackoff    = time.Second
	webhookPrefix   = "whsec_"
)

var errDelivery = errors.New("webhook delivery failed")

// cloudEvent is a CloudEvents 1.0 event in structured JSON mode.
type cloudEvent struct {
	SpecVersion     string    `json:"specversion"`
	ID              string    `json:"id"`
	Source          string    `json:"source"`
	Type            string    `json:"type"`
	Subject         string    `json:"subject"`
	Time            time.Time `json:"time"`
	DataContentType string    `json:"datacontenttype"`
	Data            eventData `json:"data"`
}

type eventData struct {
	wire.RequestStatus

	ReviewURL string `json:"reviewUrl"`
	Actor     string `json:"actor,omitempty"`
}

type webhook struct {
	url    string
	label  string // scheme and host: the path or query may hold a token
	secret []byte
}

// notifier delivers events off the request path, dropping them when its queue is
// full rather than slowing a decision.
type notifier struct {
	chat     *alerting.Sender
	web      bool // approvers sign in on the service's pages
	admin    bool // approvers use the admin socket
	webhooks []webhook
	client   *http.Client
	queue    chan cloudEvent
	log      *slog.Logger
	backoff  time.Duration
}

func newNotifier(cfg NotifyConfig, lg *slog.Logger) (*notifier, error) {
	n := &notifier{
		client: &http.Client{
			Timeout: deliverTimeout,
			// A redirect would resend the signed body wherever it pointed.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		queue:   make(chan cloudEvent, notifyQueue),
		log:     lg,
		backoff: firstBackoff,
	}

	if cfg.URLsFile != "" {
		urls, err := os.ReadFile(cfg.URLsFile)
		if err != nil {
			return nil, fmt.Errorf("notify urlsFile: %w", err)
		}

		n.chat, err = alerting.NewSender(string(urls), n.client)
		if err != nil {
			return nil, fmt.Errorf("notify urlsFile: %w", err)
		}
	}

	for _, wh := range cfg.Webhooks {
		if !strings.HasPrefix(wh.URL, "https://") {
			return nil, fmt.Errorf("%w: webhook %q must be https", errConfig, wh.URL)
		}

		secret, err := webhookSecret(wh.SecretFile)
		if err != nil {
			return nil, err
		}

		n.webhooks = append(n.webhooks, webhook{url: wh.URL, label: webhookLabel(wh.URL), secret: secret})
	}

	return n, nil
}

// webhookSecret reads a Standard Webhooks secret: whsec_ and base64, or raw bytes.
func webhookSecret(path string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: every webhook needs a secretFile", errConfig)
	}

	data, err := os.ReadFile(path) //nolint:gosec // an operator-chosen secret path
	if err != nil {
		return nil, fmt.Errorf("webhook secretFile: %w", err)
	}

	raw := strings.TrimSpace(string(data))

	if encoded, ok := strings.CutPrefix(raw, webhookPrefix); ok {
		secret, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("webhook secretFile: %w", err)
		}

		raw = string(secret)
	}

	if len(raw) < 24 {
		return nil, fmt.Errorf("%w: webhook secret shorter than 24 bytes", errConfig)
	}

	return []byte(raw), nil
}

func (n *notifier) enabled() bool {
	return n.chat != nil || len(n.webhooks) > 0
}

// publish queues an event; it never blocks.
func (n *notifier) publish(ev cloudEvent) {
	if !n.enabled() {
		return
	}

	select {
	case n.queue <- ev:
	default:
		n.log.Warn("grants.notify_dropped", "type", ev.Type, "request", ev.Data.ID)
	}
}

func (n *notifier) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-n.queue:
			n.deliver(ctx, ev)
		}
	}
}

func (n *notifier) deliver(ctx context.Context, ev cloudEvent) {
	if n.chat != nil && ev.Type == EventRequestCreated {
		err := n.chat.Send(ctx, "g0efilter grant request", n.chatMessage(ev))
		if err != nil {
			n.log.Warn("grants.notify_failed", "target", n.chat.Targets(), "err", err)
		}
	}

	body, err := json.Marshal(ev)
	if err != nil {
		n.log.Error("grants.notify_failed", "err", err)

		return
	}

	for _, wh := range n.webhooks {
		err := n.post(ctx, wh, ev.ID, body)
		if err != nil {
			n.log.Warn("grants.notify_failed", "webhook", wh.label, "type", ev.Type, "err", err)
		}
	}
}

// SECURITY: a chat message carries a review link and nothing that approves:
// deciding takes a signed-in approver on the service's own page, or the admin
// socket. The workload's reason stays out of chat, where its markup or a bare URL
// could render as a convincing link; it is shown escaped on the review page, in
// "admin list" and in webhook events, for a consumer that escapes it itself.
func (n *notifier) chatMessage(ev cloudEvent) string {
	d := ev.Data
	msg := fmt.Sprintf("%s asks for %s/%s:%s for %d min.", d.Workload, d.Protocol, d.Host, strconv.Itoa(d.Port), d.Minutes)

	if n.web {
		msg += "\nReview: " + d.ReviewURL
	}

	if n.admin {
		msg += "\nOn the approval service: g0efilter-grants admin list"
	}

	return msg
}

// post delivers one signed event, retrying a transport error, 408, 429 or 5xx
// with backoff, and stopping at once on any other answer.
func (n *notifier) post(ctx context.Context, wh webhook, id string, body []byte) error {
	wait := n.backoff

	var last error

	for attempt := 1; attempt <= deliverAttempts; attempt++ {
		retry, err := n.postOnce(ctx, wh, id, body)
		if err == nil {
			return nil
		}

		last = err

		if !retry || attempt == deliverAttempts {
			break
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", errDelivery, ctx.Err())
		case <-time.After(wait):
		}

		wait *= 4
	}

	return last
}

func (n *notifier) postOnce(ctx context.Context, wh webhook, id string, body []byte) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, deliverTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wh.url, bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("%w: %w", errDelivery, withoutURL(err))
	}

	ts := strconv.FormatInt(time.Now().Unix(), 10)

	req.Header.Set("Content-Type", "application/cloudevents+json")
	req.Header.Set("Webhook-Id", id)
	req.Header.Set("Webhook-Timestamp", ts)
	req.Header.Set("Webhook-Signature", signWebhook(wh.secret, id, ts, body))

	resp, err := n.client.Do(req)
	if err != nil {
		return true, fmt.Errorf("%w: %w", errDelivery, withoutURL(err))
	}

	_ = resp.Body.Close()

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return false, nil
	case resp.StatusCode == http.StatusRequestTimeout, resp.StatusCode == http.StatusTooManyRequests,
		resp.StatusCode >= http.StatusInternalServerError:
		return true, fmt.Errorf("%w: %s", errDelivery, resp.Status)
	default:
		return false, fmt.Errorf("%w: %s", errDelivery, resp.Status)
	}
}

// signWebhook is the Standard Webhooks v1 signature: HMAC-SHA256 over
// "id.timestamp.body", base64-encoded.
func signWebhook(secret []byte, id, ts string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(id + "." + ts + "."))
	mac.Write(body)

	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func webhookLabel(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "unparsable webhook URL"
	}

	return u.Scheme + "://" + u.Host
}

// withoutURL drops the request URL net/http puts in its errors.
func withoutURL(err error) error {
	if ue, ok := errors.AsType[*url.Error](err); ok {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}

	return err
}
