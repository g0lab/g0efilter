package alerting

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
)

const (
	ntfyDefaultHost = "ntfy.sh"
	ntfyMaxTopic    = 64
)

var (
	errNtfyTopic        = errors.New("invalid topic: use up to 64 letters, digits, underscores, and dashes")
	errNtfyScheme       = errors.New("scheme must be http or https")
	errNtfyServerRefuse = errors.New("ntfy refused the message")
)

//nolint:gochecknoglobals // read-only option names
var ntfyKeys = keySet([]string{
	optTitle, "token", "scheme", "click", "attach", "filename", optDelay, "email", optIcon, "tags", "actions",
	optPriority, "markdown", "cache", "firebase", optSkipTLSVerify, optDisableTLS,
}, map[string]string{"at": optDelay, "in": optDelay, "disabletlsverification": optSkipTLSVerify})

// ntfyPriorities are indexed by ntfy's priority number; the empty name sends none.
//
//nolint:gochecknoglobals // read-only enum names
var ntfyPriorities = []string{"", "Min", "Low", "Default", "High", "Max"}

//nolint:gochecknoglobals // read-only enum aliases
var ntfyPriorityAliases = map[string]int{"1": 1, "2": 2, "3": 3, "4": 4, "5": 5, "urgent": 5}

type ntfyService struct {
	client    *http.Client
	header    http.Header
	endpoint  string
	jsonTopic string
	markdown  bool
}

// ntfyPublish is the JSON body for a topic behind a base path, which ntfy takes at
// the base path itself.
type ntfyPublish struct {
	Topic    string `json:"topic"`
	Message  string `json:"message"`
	Markdown bool   `json:"markdown,omitzero"`
}

type ntfyReply struct {
	Message string `json:"error"`
	Link    string `json:"link"`
	Code    int64  `json:"code"`
}

// parseNtfy reads "ntfy://[user:pass@]host/[base/path/]topic?...".
func parseNtfy(serviceURL *url.URL, via transport) (target, error) {
	host, port, err := splitHost(serviceURL.Host)
	if err != nil {
		return target{}, fmt.Errorf("host: %w", err)
	}

	if host == "" {
		host = ntfyDefaultHost
	}

	topic := strings.TrimPrefix(serviceURL.Path, "/")
	if !validNtfyTopic(topic) {
		return target{}, errNtfyTopic
	}

	// shoutrrr kept a literal ";" for the actions list, which ParseQuery refuses.
	opts, err := parseOptions(strings.ReplaceAll(serviceURL.RawQuery, ";", "%3b"), ntfyKeys)
	if err != nil {
		return target{}, err
	}

	service, err := newNtfyService(opts, serviceURL.User)
	if err != nil {
		return target{}, err
	}

	service.client = via.client

	err = service.setEndpoint(opts, joinHost(host, port), topic)
	if err != nil {
		return target{}, err
	}

	return target{send: service.send}, nil
}

func newNtfyService(opts options, user *url.Userinfo) (*ntfyService, error) {
	err := opts.refuseInsecure()
	if err != nil {
		return nil, err
	}

	header, err := ntfyHeader(opts)
	if err != nil {
		return nil, err
	}

	ntfyAuthorization(header, opts.text("token", ""), user)

	markdown, err := opts.flag("markdown", false)
	if err != nil {
		return nil, err
	}

	return &ntfyService{header: header, markdown: markdown}, nil
}

func ntfyHeader(opts options) (http.Header, error) {
	priority, err := opts.enum(optPriority, ntfyPriorities, ntfyPriorityAliases, 3)
	if err != nil {
		return nil, err
	}

	header := http.Header{"User-Agent": {userAgent}}

	for name, value := range map[string]string{
		"Priority": ntfyPriorities[priority],
		"Tags":     strings.Join(opts.list("tags", ","), ","),
		"Delay":    opts.text(optDelay, ""),
		"Actions":  strings.Join(opts.list("actions", ";"), ";"),
		"Click":    opts.text("click", ""),
		"Attach":   opts.text("attach", ""),
		"X-Icon":   opts.text(optIcon, ""),
		"Filename": opts.text("filename", ""),
		"Email":    opts.text("email", ""),
	} {
		if value != "" {
			header.Set(name, value)
		}
	}

	for name, option := range map[string]string{"Cache": "cache", "Firebase": "firebase"} {
		enabled, err := opts.flag(option, true)
		if err != nil {
			return nil, err
		}

		if !enabled {
			header.Set(name, "no")
		}
	}

	return header, nil
}

// ntfyAuthorization prefers a token to the URL's user and password.
func ntfyAuthorization(header http.Header, token string, user *url.Userinfo) {
	if token != "" {
		header.Set("Authorization", "Bearer "+token)

		return
	}

	if user == nil {
		return
	}

	password, _ := user.Password()
	if user.Username() != "" || password != "" {
		credentials := base64.StdEncoding.EncodeToString([]byte(user.Username() + ":" + password))
		header.Set("Authorization", "Basic "+credentials)
	}
}

func (n *ntfyService) setEndpoint(opts options, host, topic string) error {
	disableTLS, err := ntfyDisableTLS(opts)
	if err != nil {
		return err
	}

	scheme := schemeHTTPS
	if disableTLS {
		scheme = schemeHTTP
	}

	apiPath := topic

	switch base, name := path.Split(topic); {
	case base != "":
		apiPath, n.jsonTopic = base, name
		n.header.Set("Content-Type", contentTypeJSON)
	case n.markdown:
		n.header.Set("Content-Type", "text/markdown")
	default:
		n.header.Set("Content-Type", "text/plain; charset=utf-8")
	}

	n.endpoint = (&url.URL{Scheme: scheme, Host: host, Path: apiPath}).String()

	return nil
}

// ntfyDisableTLS honors the deprecated scheme option, which an explicit
// disabletls overrides, as in shoutrrr.
func ntfyDisableTLS(opts options) (bool, error) {
	disableTLS, err := opts.flag(optDisableTLS, false)
	if _, explicit := opts[optDisableTLS]; explicit || err != nil {
		return disableTLS, err
	}

	switch scheme := opts.text("scheme", schemeHTTPS); {
	case strings.EqualFold(scheme, schemeHTTPS):
		return disableTLS, nil
	case strings.EqualFold(scheme, schemeHTTP):
		return true, nil
	default:
		return false, errNtfyScheme
	}
}

func validNtfyTopic(topic string) bool {
	dir, name := path.Split(topic)
	if !isNtfyTopicName(name) {
		return false
	}

	if dir == "" {
		return true
	}

	base := dir[:len(dir)-1]

	return base != "" && base[0] != '/' && base[len(base)-1] != '/' && !strings.Contains(base, "//") &&
		validPathSegments(base)
}

func isNtfyTopicName(name string) bool {
	return name != "" && len(name) <= ntfyMaxTopic &&
		allASCII(name, func(c rune) bool { return isASCIIAlnum(c) || c == '-' || c == '_' })
}

func (n *ntfyService) send(ctx context.Context, title, message string) error {
	body, err := n.body(message)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.endpoint, body)
	if err != nil {
		return fmt.Errorf("create request: %w", redactURLError(err))
	}

	req.Header = n.header.Clone()
	if title != "" {
		req.Header.Set("Title", title)
	}

	err = doJSON(n.client, req, &ntfyReply{})
	if err == nil {
		return nil
	}

	var reply ntfyReply
	if errorReply(err, &reply) && (reply.Code != 0 || reply.Message != "") {
		return fmt.Errorf("%w: %q (%d)", errNtfyServerRefuse, reply.Message, reply.Code)
	}

	return err
}

func (n *ntfyService) body(message string) (io.Reader, error) {
	if n.jsonTopic == "" {
		return strings.NewReader(message), nil
	}

	data, err := marshalJSON(ntfyPublish{Topic: n.jsonTopic, Message: message, Markdown: n.markdown})
	if err != nil {
		return nil, err
	}

	return bytes.NewReader(data), nil
}
