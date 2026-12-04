package alerting

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const (
	genericScheme       = "generic"
	genericPlainContent = "text/plain"
	genericEscapePrefix = "__"
	genericHeaderPrefix = '@'
	genericExtraPrefix  = '$'
)

//nolint:gochecknoglobals // read-only option names
var genericKeys = keySet([]string{
	"contenttype", "template", optTitle, "titlekey", "messagekey", "method", optDisableTLS, optSkipTLSVerify,
}, nil)

type genericService struct {
	client      *http.Client
	headers     map[string]string
	extra       map[string]string
	webhook     string
	method      string
	contentType string
	titleKey    string
	messageKey  string
	json        bool
}

// parseGeneric reads "generic://host/path?..." or "generic+https://...": unknown keys pass on to
// the webhook, "@name" sets a header, "$name" a JSON field, and "__name" passes on a key of ours.
func parseGeneric(serviceURL *url.URL, via transport) (target, error) {
	query, err := url.ParseQuery(serviceURL.RawQuery)
	if err != nil {
		return target{}, errInvalidQuery
	}

	headers, extra := splitGenericCustom(query)

	opts, err := splitGenericOptions(query)
	if err != nil {
		return target{}, err
	}

	service, err := newGenericService(opts, via.client)
	if err != nil {
		return target{}, err
	}

	service.headers, service.extra = headers, extra

	disableTLS, err := opts.flag(optDisableTLS, false)
	if err != nil {
		return target{}, err
	}

	// The "+http" of a custom URL decides the scheme, whatever disabletls says.
	if _, scheme, custom := strings.Cut(strings.ToLower(serviceURL.Scheme), "+"); custom {
		disableTLS = scheme == schemeHTTP
	}

	service.webhook, err = genericWebhook(serviceURL, query, disableTLS)
	if err != nil {
		return target{}, err
	}

	return target{send: service.send}, nil
}

func newGenericService(opts options, client *http.Client) (*genericService, error) {
	err := opts.refuseInsecure()
	if err != nil {
		return nil, err
	}

	template := opts.text("template", "")

	// Named templates were never loaded here, so a send with one always failed.
	if template != "" && template != "json" && template != "JSON" {
		return nil, fmt.Errorf("%w: template %q, use template=json", errUnsupportedOption, template)
	}

	service := &genericService{
		client:      client,
		method:      opts.text("method", http.MethodPost),
		contentType: opts.text("contenttype", ""),
		titleKey:    opts.text("titlekey", optTitle),
		messageKey:  opts.text("messagekey", "message"),
		json:        template != "",
	}

	if service.contentType == "" {
		service.contentType = genericPlainContent
		if service.json {
			service.contentType = contentTypeJSON
		}
	}

	return service, nil
}

func splitGenericCustom(query url.Values) (map[string]string, map[string]string) {
	headers := map[string]string{}
	extra := map[string]string{}

	for key, values := range query {
		if len(key) <= 1 {
			continue
		}

		switch key[0] {
		case genericHeaderPrefix:
			headers[genericHeaderName(key[1:])] = values[0]
		case genericExtraPrefix:
			extra[key[1:]] = values[0]
		default:
			continue
		}

		delete(query, key)
	}

	return headers, extra
}

// splitGenericOptions removes the keys generic reads, and unescapes "__key" for a
// webhook that needs one of them in its own query.
func splitGenericOptions(query url.Values) (options, error) {
	ours := url.Values{}

	for key, values := range query {
		if _, ok := genericKeys[strings.ToLower(key)]; ok {
			ours[key] = values
			delete(query, key)
		}
	}

	for _, key := range slices.Sorted(maps.Keys(query)) {
		name, escaped := strings.CutPrefix(key, genericEscapePrefix)
		if _, ours := genericKeys[strings.ToLower(name)]; escaped && ours {
			query[name] = query[key]
			delete(query, key)
		}
	}

	return readOptions(ours, genericKeys)
}

func genericWebhook(serviceURL *url.URL, query url.Values, disableTLS bool) (string, error) {
	host, _, err := splitHost(serviceURL.Host)
	if err != nil {
		return "", fmt.Errorf("host: %w", err)
	}

	if host == "" {
		return "", errInvalidHost
	}

	webhook := *serviceURL
	webhook.Scheme = schemeHTTPS

	if disableTLS {
		webhook.Scheme = schemeHTTP
	}

	webhook.RawQuery = query.Encode()

	return webhook.String(), nil
}

// genericHeaderName turns "contentType" or "content-type" into "Content-Type".
func genericHeaderName(key string) string {
	var name strings.Builder

	name.Grow(len(key) * 2)

	var previous rune

	for _, c := range key {
		switch {
		case isASCIIUpper(c) && (isASCIILower(previous) || isASCIIDigit(previous)):
			name.WriteRune('-')
			name.WriteRune(c)
		case isASCIILower(c) && (previous == 0 || previous == '-'):
			name.WriteRune(c - ('a' - 'A'))
		default:
			name.WriteRune(c)
		}

		previous = c
	}

	return name.String()
}

func (g *genericService) send(ctx context.Context, title, message string) error {
	body, err := g.payload(title, message)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, g.method, g.webhook, body)
	if err != nil {
		return fmt.Errorf("create request: %w", redactURLError(err))
	}

	req.Header.Set("Content-Type", g.contentType)
	req.Header.Set("Accept", g.contentType)

	for name, value := range g.headers {
		req.Header.Set(name, value)
	}

	got, err := do(g.client, req)
	if got.code == 0 {
		return err
	}

	if !got.ok() {
		return fmt.Errorf("%w: %s", errUnexpectedStatus, got.status)
	}

	return nil
}

// payload is the bare message, or with a JSON template the title, message and
// "$" fields, which win over both.
func (g *genericService) payload(title, message string) (io.Reader, error) {
	if !g.json {
		return strings.NewReader(message), nil
	}

	fields := map[string]string{g.titleKey: title}
	fields[g.messageKey] = message
	maps.Copy(fields, g.extra)

	data, err := marshalJSON(fields)
	if err != nil {
		return nil, err
	}

	return bytes.NewReader(data), nil
}
