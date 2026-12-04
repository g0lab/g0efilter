package alerting

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	gotifyLegacyToken    = 15
	gotifyEnhancedToken  = 49
	gotifyAppPrefix      = "gtfya."
	gotifyClientPrefix   = "gtfyc."
	gotifyMinPriority    = -2
	gotifyMaxPriority    = 10
	gotifyLegacyAppStart = 'A'
	gotifyLegacyClient   = 'C'
)

var (
	errGotifyToken       = errors.New("invalid gotify application token")
	errGotifyClientToken = errors.New("client tokens need an application ID, so use an application token")
	errGotifyPriority    = errors.New("priority must be from -2 to 10")
	errGotifyExtras      = errors.New("extras must be a JSON object")
	errGotifyPath        = errors.New("invalid subpath")
	errGotifyEmpty       = errors.New("message is empty")
	errGotifyServer      = errors.New("gotify refused the message")
)

//nolint:gochecknoglobals // read-only option names
var gotifyKeys = keySet([]string{
	optTitle, "date", optPriority, optDisableTLS, optSkipTLSVerify, "useheader", "extras",
}, map[string]string{"insecureskipverify": optSkipTLSVerify})

type gotifyService struct {
	client   *http.Client
	extras   map[string]any
	priority *int
	endpoint string
	token    string
}

type gotifyMessage struct {
	Extras   map[string]any `json:"extras,omitzero"`
	Priority *int           `json:"priority,omitzero"`
	Message  string         `json:"message"`
	Title    string         `json:"title"`
}

type gotifyReply struct {
	Name        string `json:"error"`
	Description string `json:"errorDescription"`
	Code        uint64 `json:"errorCode"`
}

// parseGotify reads "gotify://host[:port][/subpath]/token?...".
func parseGotify(serviceURL *url.URL, via transport) (target, error) {
	subpath, token := gotifyPath(serviceURL.Path)

	err := validateGotify(serviceURL.Host, subpath, token)
	if err != nil {
		return target{}, err
	}

	opts, err := parseOptions(serviceURL.RawQuery, gotifyKeys)
	if err != nil {
		return target{}, err
	}

	err = opts.refuseInsecure()
	if err != nil {
		return target{}, err
	}

	service := &gotifyService{client: via.client}

	err = service.setOptions(opts)
	if err != nil {
		return target{}, err
	}

	err = service.setEndpoint(opts, serviceURL.Host, subpath, token)
	if err != nil {
		return target{}, err
	}

	return target{send: service.send}, nil
}

// gotifyPath splits the token, the last segment, from the server's subpath.
func gotifyPath(urlPath string) (string, string) {
	urlPath = strings.TrimSuffix(urlPath, "/")
	tokenIndex := strings.LastIndex(urlPath, "/") + 1

	subpath := urlPath[:tokenIndex]
	if subpath == "/" {
		subpath = ""
	}

	return subpath, urlPath[tokenIndex:]
}

func validateGotify(authority, subpath, token string) error {
	host, _, err := splitHost(authority)
	if err != nil {
		return fmt.Errorf("host: %w", err)
	}

	if host == "" {
		return errInvalidHost
	}

	if !validPathSegments(subpath) {
		return errGotifyPath
	}

	switch {
	case gotifyTokenForm(token, gotifyAppPrefix, gotifyLegacyAppStart):
		return nil
	case gotifyTokenForm(token, gotifyClientPrefix, gotifyLegacyClient):
		return fmt.Errorf("%w: %w", errGotifyToken, errGotifyClientToken)
	default:
		return errGotifyToken
	}
}

// gotifyTokenForm accepts a prefixed token, or a 15-character legacy one.
func gotifyTokenForm(token, prefix string, legacyStart byte) bool {
	if strings.HasPrefix(token, prefix) {
		return len(token) >= gotifyEnhancedToken
	}

	return len(token) == gotifyLegacyToken && token[0] == legacyStart &&
		allASCII(token[1:], func(c rune) bool { return isASCIIAlnum(c) || strings.ContainsRune(".-_", c) })
}

func (g *gotifyService) setOptions(opts options) error {
	if _, set := opts[optPriority]; set {
		priority, err := opts.integer(optPriority, strconv.IntSize, 0)
		if err != nil {
			return err
		}

		if priority < gotifyMinPriority || priority > gotifyMaxPriority {
			return errGotifyPriority
		}

		g.priority = new(int(priority))
	}

	extras := opts.text("extras", "")
	if extras == "" {
		return nil
	}

	// The same lenient decoding shoutrrr gave user input.
	err := json.Unmarshal([]byte(extras), &g.extras,
		json.MatchCaseInsensitiveNames(true), jsonv1.MatchCaseSensitiveDelimiter(true),
		jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true), jsonv1.MergeWithLegacySemantics(true))
	if err != nil {
		return errGotifyExtras
	}

	return nil
}

func (g *gotifyService) setEndpoint(opts options, host, subpath, token string) error {
	disableTLS, err := opts.flag(optDisableTLS, false)
	if err != nil {
		return err
	}

	useHeader, err := opts.flag("useheader", true)
	if err != nil {
		return err
	}

	endpoint := url.URL{Scheme: schemeHTTPS, Host: host, Path: strings.TrimSuffix(subpath, "/") + "/message"}
	if disableTLS {
		endpoint.Scheme = schemeHTTP
	}

	if useHeader {
		g.token = token
	} else {
		endpoint.RawQuery = url.Values{"token": {token}}.Encode()
	}

	g.endpoint = endpoint.String()

	return nil
}

func (g *gotifyService) send(ctx context.Context, title, message string) error {
	if message == "" {
		return errGotifyEmpty
	}

	data, err := marshalJSON(gotifyMessage{Extras: g.extras, Priority: g.priority, Message: message, Title: title})
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.endpoint, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("create request: %w", redactURLError(err))
	}

	req.Header.Set("Content-Type", contentTypeJSON)

	if g.token != "" {
		req.Header.Set("X-Gotify-Key", g.token)
	}

	err = doJSON(g.client, req, &struct{}{})
	if err == nil {
		return nil
	}

	var reply gotifyReply
	if errorReply(err, &reply) && reply.Name != "" {
		return fmt.Errorf("%w: %q (%d): %q", errGotifyServer, reply.Name, reply.Code, reply.Description)
	}

	return err
}
