package alerting

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	sendTimeout        = 30 * time.Second
	defaultHTTPTimeout = 10 * time.Second
)

var (
	errUnsupportedService = errors.New("unsupported notification service")
	errInvalidURL         = errors.New("invalid notification url")
)

// dialFunc reaches smtp servers, which bypass the HTTP client.
type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// transport is how every service reaches its server: through the marked client and
// dialer, or the filter blocks its own alerts.
type transport struct {
	client *http.Client
	dial   dialFunc
}

type target struct {
	send   func(ctx context.Context, title, message string) error
	name   string
	label  string
	budget time.Duration
}

type serviceParser func(serviceURL *url.URL, via transport) (target, error)

// The URL formats are shoutrrr's (https://shoutrrr.nickfedor.com/), so existing
// NOTIFICATION_URLS keep working.
var services = map[string]serviceParser{ //nolint:gochecknoglobals // read-only scheme registry
	"discord":  parseDiscord,
	"generic":  parseGeneric,
	"gotify":   parseGotify,
	"ntfy":     parseNtfy,
	"pushover": parsePushover,
	"slack":    parseSlack,
	"smtp":     parseSMTP,
	"teams":    parseTeams,
	"telegram": parseTelegram,
}

// sender fans one alert out to every service in NOTIFICATION_URLS.
type sender struct {
	targets  string
	services []target
}

// newSender skips URLs it cannot use, so a service dropped in an upgrade does not
// silence the others. It fails only when no URL is usable.
func newSender(rawURLs []string, client *http.Client, dial dialFunc) (*sender, error) {
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout, CheckRedirect: refuseRedirect}
	}

	via := transport{client: client, dial: dial}
	s := &sender{}

	var errs []error

	for _, raw := range rawURLs {
		service, err := parseService(raw, via)
		if err != nil {
			slog.Error("notification.target_invalid", "err", err)

			errs = append(errs, err)

			continue
		}

		s.services = append(s.services, service)
	}

	if len(s.services) == 0 {
		return nil, fmt.Errorf("create notification sender: %w", errors.Join(errs...))
	}

	labels := make([]string, 0, len(s.services))
	for _, service := range s.services {
		labels = append(labels, service.label)
	}

	s.targets = strings.Join(labels, " ")

	return s, nil
}

// parseService maps a scheme, or generic's "generic+https" form, to its service.
func parseService(raw string, via transport) (target, error) {
	serviceURL, err := url.Parse(raw)
	if err != nil {
		return target{}, fmt.Errorf("%w: %s", errInvalidURL, redact(raw))
	}

	scheme, _, custom := strings.Cut(strings.ToLower(serviceURL.Scheme), "+")

	parse, ok := services[scheme]
	if !ok {
		return target{}, fmt.Errorf("%s: %w %q, use one of: %s",
			redact(raw), errUnsupportedService, scheme, supportedSchemes())
	}

	if custom && scheme != genericScheme {
		return target{}, fmt.Errorf("%s: %w %q", redact(raw), errUnsupportedService, serviceURL.Scheme)
	}

	service, err := parse(serviceURL, via)
	if err != nil {
		return target{}, fmt.Errorf("%s: %w", redact(raw), err)
	}

	service.name = scheme
	service.label = redact(raw)

	return service, nil
}

// send fails only when every service failed.
func (s *sender) send(ctx context.Context, title, message string) error {
	errs := make([]error, len(s.services))

	var wg sync.WaitGroup

	for i, service := range s.services {
		wg.Go(func() {
			errs[i] = sendOne(ctx, service, title, message)
			if errs[i] != nil {
				slog.Warn("notification.target_failed", "target", service.label, "err", errs[i])
			}
		})
	}

	wg.Wait()

	failed := slices.DeleteFunc(errs, func(err error) bool { return err == nil })
	if len(failed) > 0 && len(failed) == len(s.services) {
		return fmt.Errorf("send notification: %w", errors.Join(failed...))
	}

	return nil
}

// sendOne honors a longer budget a service reports, such as an smtp URL's timeout.
func sendOne(ctx context.Context, service target, title, message string) error {
	ctx, cancel := context.WithTimeout(ctx, max(sendTimeout, service.budget))
	defer cancel()

	err := service.send(ctx, title, message)
	if err != nil {
		return fmt.Errorf("%s: %w", service.name, err)
	}

	return nil
}

func supportedSchemes() string {
	return strings.Join(slices.Sorted(maps.Keys(services)), ", ")
}

// parseURLs splits on whitespace, not commas: telegram lists its chats with commas.
func parseURLs(raw string) []string {
	return strings.Fields(raw)
}

// redact drops the token, which sits in userinfo, path or query by backend.
func redact(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "invalid-url"
	}

	return parsed.Scheme + "://" + parsed.Host
}

func redactAll(rawURLs []string) string {
	targets := make([]string, 0, len(rawURLs))

	for _, raw := range rawURLs {
		targets = append(targets, redact(raw))
	}

	return strings.Join(targets, " ")
}
