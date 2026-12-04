package alerting

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const (
	slackAPI            = "https://slack.com/api/chat.postMessage"
	slackWebhookBase    = "https://hooks.slack.com/services/"
	slackHookToken      = "hook"
	slackWebhookChannel = "webhook"
	slackMaxAttachments = 100
)

var (
	errSlackToken          = errors.New("invalid slack token")
	errSlackSeparators     = errors.New("slack token parts use different separators")
	errSlackAPIFailed      = errors.New("slack API reported a failure")
	errSlackWebhookFailed  = errors.New("slack webhook refused the message")
	errSlackUnknownFailure = errors.New("slack API reported a failure without an error")
)

//nolint:gochecknoglobals // read-only option names
var slackKeys = keySet([]string{"botname", optIcon, optColor, optTitle, "thread_ts"},
	map[string]string{"username": "botname", "icon_emoji": optIcon, "icon_url": optIcon})

// slackTokenPattern finds a token's type and three parts anywhere in its value.
//

var slackTokenPattern = regexp.MustCompile(
	`(?:(xox.|hook)[-:]|:?)([A-Z0-9]{9,})([-/,])([A-Z0-9]{9,})([-/,])([A-Za-z0-9]{24,})`)

type slackService struct {
	client *http.Client
	kind   string
	parts  string
	color  string
	config slackPayload
}

//nolint:tagliatelle // Slack's own field names
type slackPayload struct {
	Text        string            `json:"text"`
	BotName     string            `json:"username,omitempty"`
	ThreadTS    string            `json:"thread_ts,omitempty"`
	Channel     string            `json:"channel,omitempty"`
	IconEmoji   string            `json:"icon_emoji,omitempty"`
	IconURL     string            `json:"icon_url,omitempty"`
	Attachments []slackAttachment `json:"attachments,omitempty"`
}

type slackAttachment struct {
	Text  string `json:"text"`
	Color string `json:"color,omitempty"`
}

type slackReply struct {
	Error string `json:"error"`
	Ok    bool   `json:"ok"`
}

// parseSlack reads "slack://hook:T0-B0-X@webhook", "slack://xoxb:A-B-C@channel" or
// "slack://botname@T0/B0/X", each with "?" options.
func parseSlack(serviceURL *url.URL, via transport) (target, error) {
	service := &slackService{client: via.client}

	token := serviceURL.User.String()
	service.config.Channel = serviceURL.Hostname()

	if len(serviceURL.Path) > 1 {
		token = serviceURL.Hostname() + serviceURL.Path
		service.config.Channel = slackWebhookChannel
		service.config.BotName = serviceURL.User.Username()
	}

	err := service.setToken(token)
	if err != nil {
		return target{}, err
	}

	opts, err := parseOptions(serviceURL.RawQuery, slackKeys)
	if err != nil {
		return target{}, err
	}

	service.config.BotName = opts.text("botname", service.config.BotName)
	service.config.ThreadTS = opts.text("thread_ts", "")

	if icon := opts.text(optIcon, ""); isIconURL(icon) {
		service.config.IconURL = icon
	} else {
		service.config.IconEmoji = icon
	}

	if service.config.Channel == slackWebhookChannel {
		service.config.Channel = ""
	}

	service.color = opts.text(optColor, "")

	return target{send: service.send}, nil
}

func (s *slackService) setToken(value string) error {
	match := slackTokenPattern.FindStringSubmatch(value)
	if len(value) < 3 || match == nil {
		return errSlackToken
	}

	if match[3] != match[5] {
		return errSlackSeparators
	}

	s.kind = match[1]
	if s.kind == "" {
		s.kind = slackHookToken
	}

	s.parts = match[2] + "-" + match[4] + "-" + match[6]

	return nil
}

func isIconURL(icon string) bool {
	lower := strings.ToLower(icon)

	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

// payload puts the title in text and each line in its own attachment, the last
// taking the rest past Slack's limit.
func (s *slackService) payload(title, message string) slackPayload {
	payload := s.config
	payload.Text = title

	for rest := message; rest != ""; {
		line, after, _ := strings.Cut(rest, "\n")
		if len(payload.Attachments) == slackMaxAttachments-1 {
			line, after = rest, ""
		}

		payload.Attachments = append(payload.Attachments, slackAttachment{Text: line, Color: s.color})
		rest = after
	}

	return payload
}

func (s *slackService) send(ctx context.Context, title, message string) error {
	data, err := marshalJSON(s.payload(title, message))
	if err != nil {
		return err
	}

	if s.kind != slackHookToken {
		return s.sendAPI(ctx, data)
	}

	return s.sendWebhook(ctx, data)
}

func (s *slackService) sendAPI(ctx context.Context, data []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, slackAPI, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("create request: %w", redactURLError(err))
	}

	req.Header.Set("Content-Type", contentTypeJSON)
	req.Header.Set("Authorization", "Bearer "+s.kind+"-"+s.parts)

	var reply slackReply

	err = doJSON(s.client, req, &reply)
	if err != nil {
		return err
	}

	if !reply.Ok {
		if reply.Error != "" {
			return fmt.Errorf("%w: %q", errSlackAPIFailed, reply.Error)
		}

		return errSlackUnknownFailure
	}

	return nil
}

// sendWebhook accepts an empty or "ok" reply; a redirect is judged by status alone.
func (s *slackService) sendWebhook(ctx context.Context, data []byte) error {
	webhook := slackWebhookBase + strings.ReplaceAll(s.parts, "-", "/")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhook, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("create request: %w", redactURLError(err))
	}

	req.Header.Set("Content-Type", contentTypeJSON)

	got, err := do(s.client, req)
	if got.code == 0 || err != nil && !errors.Is(err, errResponseTooLarge) {
		return err
	}

	redirected := got.code >= http.StatusMultipleChoices && got.code < http.StatusBadRequest
	if !redirected && len(got.body) != 0 && string(got.body) != "ok" {
		return fmt.Errorf("%w: %q", errSlackWebhookFailed, ellipsis(string(got.body), maxReason))
	}

	if got.code != http.StatusOK {
		return fmt.Errorf("%w: %s", errUnexpectedStatus, got.status)
	}

	return nil
}
