package alerting

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	teamsTimeout          = 30 * time.Second
	teamsPowerPlatform    = ".environment.api.powerplatform.com"
	teamsDirectPrefix     = "/powerautomate/automations/direct/"
	teamsWorkflowsSegment = "workflows/"
)

var (
	errTeamsHost       = errors.New("host is required: the Power Automate workflow webhook URL")
	errTeamsWebhookURL = errors.New("invalid webhook URL format")
)

//nolint:gochecknoglobals // read-only option names
var teamsKeys = keySet([]string{"host", optTitle, optColor}, nil)

//nolint:gochecknoglobals // read-only host list
var teamsLogicAppsSuffixes = []string{".logic.azure.com", ".logic.azure.us", ".logic.azure.cn"}

type teamsService struct {
	client  *http.Client
	webhook string
	color   string
}

type teamsPayload struct {
	Type        string            `json:"type"`
	Attachments []teamsAttachment `json:"attachments"`
}

type teamsAttachment struct {
	ContentType string      `json:"contentType"`
	ContentURL  *string     `json:"contentUrl"`
	Content     teamsCardV1 `json:"content"`
}

type teamsCardV1 struct {
	Schema  string       `json:"$schema"`
	Type    string       `json:"type"`
	Version string       `json:"version"`
	Body    []teamsBlock `json:"body"`
}

type teamsBlock struct {
	Type   string `json:"type"`
	Text   string `json:"text,omitempty"`
	Color  string `json:"color,omitempty"`
	Weight string `json:"weight,omitempty"`
	Size   string `json:"size,omitempty"`
	Wrap   bool   `json:"wrap,omitzero"`
}

// parseTeams reads "teams://?host=<workflow webhook URL>&title=&color=". shoutrrr
// accepted a URL without a host and failed every send; it fails here instead.
func parseTeams(serviceURL *url.URL, via transport) (target, error) {
	opts, err := parseOptions(serviceURL.RawQuery, teamsKeys)
	if err != nil {
		return target{}, err
	}

	service := &teamsService{client: via.client, webhook: opts.text("host", ""), color: opts.text(optColor, "")}

	if service.webhook == "" {
		return target{}, errTeamsHost
	}

	err = validateTeamsWebhook(service.webhook)
	if err != nil {
		return target{}, err
	}

	return target{send: service.send, budget: teamsTimeout}, nil
}

// validateTeamsWebhook accepts only a Power Automate or Logic Apps workflow URL
// with its signature, so the card cannot go to another host.
func validateTeamsWebhook(rawURL string) error {
	webhook, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("%w: the URL does not parse", errTeamsWebhookURL)
	}

	if !isTeamsWorkflow(webhook) {
		return fmt.Errorf("%w: not a Power Automate workflow webhook URL", errTeamsWebhookURL)
	}

	query, err := url.ParseQuery(webhook.RawQuery)
	if err != nil || query.Get("sig") == "" {
		return fmt.Errorf("%w: the URL has no sig parameter", errTeamsWebhookURL)
	}

	return nil
}

func isTeamsWorkflow(webhook *url.URL) bool {
	if webhook.Scheme != schemeHTTPS || webhook.User != nil || webhook.Opaque != "" {
		return false
	}

	host, _, err := splitHost(webhook.Host)
	if err != nil {
		return false
	}

	host = strings.ToLower(host)
	escaped := webhook.EscapedPath()
	rest, direct := strings.CutPrefix(escaped, teamsDirectPrefix)

	switch {
	case teamsSubdomain(host, teamsPowerPlatform):
		return direct && teamsReachesWorkflows(rest)
	case slices.ContainsFunc(teamsLogicAppsSuffixes, func(suffix string) bool { return teamsSubdomain(host, suffix) }):
		if direct {
			return teamsReachesWorkflows(rest)
		}

		return strings.HasPrefix(escaped, "/"+teamsWorkflowsSegment)
	default:
		return false
	}
}

func teamsSubdomain(host, suffix string) bool {
	labels, found := strings.CutSuffix(host, suffix)
	if !found {
		return false
	}

	for label := range strings.SplitSeq(labels, ".") {
		if !isLDHLabel(label) {
			return false
		}
	}

	return true
}

func teamsReachesWorkflows(path string) bool {
	for !strings.HasPrefix(path, teamsWorkflowsSegment) {
		segment, rest, found := strings.Cut(path, "/")
		if !found || !isLDHLabel(segment) {
			return false
		}

		path = rest
	}

	return true
}

func isLDHLabel(label string) bool {
	return label != "" && allASCII(label, func(c rune) bool { return isASCIIAlnum(c) || c == '-' })
}

func teamsColor(color string) string {
	switch strings.ToLower(color) {
	case "red", "attention", "danger":
		return "attention"
	case "orange", "yellow", "warning", "warn":
		return "warning"
	case "green", "good", "success":
		return "good"
	case "blue", "accent":
		return "accent"
	case "dark", "light":
		return strings.ToLower(color)
	default:
		return "default"
	}
}

func (t *teamsService) payload(title, message string) teamsPayload {
	lines := strings.Split(message, "\n")
	body := make([]teamsBlock, 0, len(lines)+1)

	if title != "" {
		body = append(body, teamsBlock{
			Type: "TextBlock", Text: title, Weight: "Bolder", Size: "Medium", Color: teamsColor(t.color),
		})
	}

	for _, line := range lines {
		if strings.TrimSpace(line) != "" {
			body = append(body, teamsBlock{Type: "TextBlock", Text: line, Wrap: true})
		}
	}

	return teamsPayload{
		Type: "message",
		Attachments: []teamsAttachment{{
			ContentType: "application/vnd.microsoft.card.adaptive",
			Content: teamsCardV1{
				Schema:  "http://adaptivecards.io/schemas/adaptive-card.json",
				Type:    "AdaptiveCard",
				Version: "1.2",
				Body:    body,
			},
		}},
	}
}

func (t *teamsService) send(ctx context.Context, title, message string) error {
	data, err := marshalJSON(t.payload(title, message))
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.webhook, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("create request: %w", redactURLError(err))
	}

	req.Header.Set("Content-Type", contentTypeJSON)

	got, err := do(t.client, req)
	if got.code == 0 {
		return err
	}

	if got.code != http.StatusOK && got.code != http.StatusAccepted {
		return fmt.Errorf("%w: %s", errUnexpectedStatus, got.status)
	}

	return nil
}
