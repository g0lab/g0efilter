package alerting

import (
	"context"
	"fmt"
	"net/http"
)

// Sender delivers one message to every configured notification service. It is
// for callers outside the filter, such as the grant approval service.
type Sender struct {
	backend *sender
}

// NewSender builds a Sender from whitespace-separated shoutrrr URLs, skipping
// unusable ones. It fails only when none can be used.
func NewSender(urls string, client *http.Client) (*Sender, error) {
	backend, err := newSender(parseURLs(urls), client, nil)
	if err != nil {
		return nil, fmt.Errorf("notification sender: %w", err)
	}

	return &Sender{backend: backend}, nil
}

// Send fails only when every service failed.
func (s *Sender) Send(ctx context.Context, title, message string) error {
	return s.backend.send(ctx, title, message)
}

// Targets lists the services with their credentials redacted.
func (s *Sender) Targets() string {
	return s.backend.targets
}
