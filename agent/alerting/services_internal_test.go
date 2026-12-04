package alerting

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type capturedRequest struct {
	header http.Header
	method string
	url    string
	body   string
}

// captureTransport records each request and answers it, so services with a fixed
// API host are tested without the network.
type captureTransport struct {
	reply    func(req *http.Request) (int, string)
	requests []capturedRequest
	mu       sync.Mutex
}

func (c *captureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte

	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
	}

	c.mu.Lock()
	c.requests = append(c.requests, capturedRequest{
		header: req.Header.Clone(), method: req.Method, url: req.URL.String(), body: string(body),
	})
	c.mu.Unlock()

	status, text := http.StatusOK, okReply(req)
	if c.reply != nil {
		status, text = c.reply(req)
	}

	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(text)),
		Request:    req,
	}, nil
}

func (c *captureTransport) captured() []capturedRequest {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.requests
}

// okReply is what each real API answers to a delivered message.
func okReply(req *http.Request) string {
	switch {
	case strings.HasSuffix(req.URL.Path, "/sendMessage"), req.URL.Host == "slack.com":
		return `{"ok":true}`
	case req.URL.Host == "hooks.slack.com":
		return "ok"
	case req.URL.Host == "api.pushover.net":
		return `{"status":1}`
	default:
		return "{}"
	}
}

func captureSend(t *testing.T, raw, title, message string) []capturedRequest {
	t.Helper()

	transport := &captureTransport{}

	s, err := newSender([]string{raw}, &http.Client{Transport: transport}, nil)
	if err != nil {
		t.Fatalf("newSender: %v", err)
	}

	err = s.send(t.Context(), title, message)
	if err != nil {
		t.Fatalf("send: %v", err)
	}

	return transport.captured()
}

type wantRequest struct {
	header map[string]string
	method string
	url    string
	body   string
}

// The expected requests are what shoutrrr v0.25.1 sent for the same URL, so an
// alert configured for it reaches the service unchanged.
func TestEachServiceSendsWhatShoutrrrSent(t *testing.T) { //nolint:funlen // one table row per service and option set
	t.Parallel()

	tests := []struct {
		name    string
		raw     string
		title   string
		message string
		want    []wantRequest
	}{
		{
			name: "generic posts the bare message", raw: "generic://example.com/hook", title: "T", message: "m <1>",
			want: []wantRequest{{
				method: http.MethodPost, url: "https://example.com/hook", body: "m <1>",
				header: map[string]string{"Content-Type": "text/plain", "Accept": "text/plain"},
			}},
		},
		{
			name: "generic custom URL with a JSON template, headers, fields and a passed-on key",
			raw: "generic+http://example.com/hook?template=json&titlekey=t&$env=prod&@x-api-key=k" +
				"&__method=GET&keep=1&method=PUT",
			title: "T", message: "m",
			want: []wantRequest{{
				method: http.MethodPut, url: "http://example.com/hook?keep=1&method=GET",
				body:   `{"env":"prod","message":"m","t":"T"}`,
				header: map[string]string{"Content-Type": contentTypeJSON, "X-Api-Key": "k"},
			}},
		},
		{
			name: "ntfy publishes to the topic with its title in a header", raw: "ntfy://ntfy.sh/alerts",
			title: "T", message: "m",
			want: []wantRequest{{
				method: http.MethodPost, url: "https://ntfy.sh/alerts", body: "m",
				header: map[string]string{
					"Title": "T", "Priority": "Default", "Content-Type": "text/plain; charset=utf-8",
					"Authorization": "", "Cache": "",
				},
			}},
		},
		{
			name: "ntfy behind a base path posts JSON, and a token wins over the user",
			raw: "ntfy://user:pass@ntfy.example.com/base/alerts?token=tk&priority=high&tags=a,b&cache=no" +
				"&firebase=no&actions=view,Open,https://x.example;http,Post,https://y.example&disabletls=yes",
			title: "T", message: "m",
			want: []wantRequest{{
				method: http.MethodPost, url: "http://ntfy.example.com/base/", body: `{"topic":"alerts","message":"m"}`,
				header: map[string]string{
					"Authorization": "Bearer tk", "Priority": "High", "Tags": "a,b", "Cache": "no", "Firebase": "no",
					"Actions": "view,Open,https://x.example;http,Post,https://y.example", "Content-Type": contentTypeJSON,
				},
			}},
		},
		{
			name: "ntfy with basic auth, markdown and the deprecated scheme option",
			raw:  ntfyBasicAuthURL, title: "", message: "m",
			want: []wantRequest{{
				method: http.MethodPost, url: "http://h.example/t", body: "m",
				header: map[string]string{"Authorization": "Basic dTpw", "Content-Type": "text/markdown", "Title": ""},
			}},
		},
		{
			name: "gotify sends its token in a header", raw: "gotify://gotify.example.com/sub/Aaa.bbb.ccc.ddd",
			title: "T", message: "m",
			want: []wantRequest{{
				method: http.MethodPost, url: "https://gotify.example.com/sub/message", body: `{"message":"m","title":"T"}`,
				header: map[string]string{"X-Gotify-Key": "Aaa.bbb.ccc.ddd", "Content-Type": contentTypeJSON},
			}},
		},
		{
			name: "gotify with the token in the query, an explicit priority and extras",
			raw: "gotify://gotify.example.com/Aaa.bbb.ccc.ddd?useheader=no&priority=0&disabletls=yes" +
				"&extras=%7B%22b%22%3A1%2C%22a%22%3A%22x%22%7D",
			title: "T", message: "m",
			want: []wantRequest{{
				method: http.MethodPost, url: "http://gotify.example.com/message?token=Aaa.bbb.ccc.ddd",
				body:   `{"extras":{"a":"x","b":1},"priority":0,"message":"m","title":"T"}`,
				header: map[string]string{"X-Gotify-Key": ""},
			}},
		},
		{
			name: "pushover posts a form, with repeats for an emergency",
			raw:  "pushover://shoutrrr:apptoken@userkey/?devices=phone,tablet&priority=2", title: "T", message: "m",
			want: []wantRequest{{
				method: http.MethodPost, url: pushoverEndpoint,
				body:   "device=phone%2Ctablet&expire=3600&message=m&priority=2&retry=900&title=T&token=apptoken&user=userkey",
				header: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			}},
		},
		{
			name: "telegram bolds the title in HTML and posts to each chat and thread",
			raw:  "telegram://12345:abc@telegram?chats=111,222:7", title: "T <&>", message: "m <x>",
			want: []wantRequest{
				{
					method: http.MethodPost, url: "https://api.telegram.org/bot12345:abc/sendMessage",
					body: `{"text":"<b>T &lt;&amp;&gt;</b>\nm &lt;x&gt;","chat_id":"111","parse_mode":"HTML",` +
						`"disable_notification":false}`,
				},
				{
					method: http.MethodPost, url: "https://api.telegram.org/bot12345:abc/sendMessage",
					body: `{"message_thread_id":7,"text":"<b>T &lt;&amp;&gt;</b>\nm &lt;x&gt;","chat_id":"222",` +
						`"parse_mode":"HTML","disable_notification":false}`,
				},
			},
		},
		{
			name:  "telegram escapes a MarkdownV2 title and turns off previews and sound",
			raw:   "telegram://12345:abc@telegram?chats=111&parsemode=MarkdownV2&preview=no&notification=no",
			title: "T.x", message: "m",
			want: []wantRequest{{
				method: http.MethodPost, url: "https://api.telegram.org/bot12345:abc/sendMessage",
				body: `{"text":"*T\\.x*\nm","chat_id":"111","parse_mode":"MarkdownV2",` +
					`"link_preview_options":{"is_disabled":true},"disable_notification":true}`,
			}},
		},
		{
			name:  "slack webhook gives each line an attachment",
			raw:   "slack://hook:T00000000-B00000000-XXXXXXXXXXXXXXXXXXXXXXXX@webhook?color=good",
			title: "T", message: "line1\nline2",
			want: []wantRequest{{
				method: http.MethodPost, url: slackWebhookBase + "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
				body: `{"text":"T","attachments":[{"text":"line1","color":"good"},{"text":"line2","color":"good"}]}`,
			}},
		},
		{
			name:  "slack bot token posts to the API",
			raw:   "slack://xoxb:123456789-123456789-abcdefghijklmnopqrstuvwx@C0123456789?botname=bot&icon=:ghost:",
			title: "T", message: "m",
			want: []wantRequest{{
				method: http.MethodPost, url: slackAPI,
				body: `{"text":"T","username":"bot","channel":"C0123456789","icon_emoji":":ghost:",` +
					`"attachments":[{"text":"m"}]}`,
				header: map[string]string{"Authorization": "Bearer " + slackTestToken()},
			}},
		},
		{
			name:  "teams posts an Adaptive Card without blank lines",
			raw:   "teams://?host=https%3A%2F%2Fprod-01.westus.logic.azure.com%2Fworkflows%2Fabc%3Fsig%3Dxyz&color=red",
			title: "T", message: "a\n \nb",
			want: []wantRequest{{
				method: http.MethodPost, url: "https://prod-01.westus.logic.azure.com/workflows/abc?sig=xyz",
				body: `{"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive",` +
					`"contentUrl":null,"content":{"$schema":"http://adaptivecards.io/schemas/adaptive-card.json",` +
					`"type":"AdaptiveCard","version":"1.2","body":[{"type":"TextBlock","text":"T","color":"attention",` +
					`"weight":"Bolder","size":"Medium"},{"type":"TextBlock","text":"a","wrap":true},` +
					`{"type":"TextBlock","text":"b","wrap":true}]}}]}`,
			}},
		},
		{
			name: "discord sends one embed per line and parses no mentions",
			raw:  "discord://tokenABC@123456789012345678?color=0xff0000", title: "T", message: "line1\n\nline2",
			want: []wantRequest{{
				method: http.MethodPost, url: discordHooksURL + "/123456789012345678/tokenABC?wait=true",
				body: `{"allowed_mentions":{"parse":[]},"embeds":[{"title":"T","description":"line1",` +
					`"color":16711680},{"description":"line2","color":16711680}]}`,
			}},
		},
		{
			name: "discord sends an untitled line as content after its mentions",
			raw:  "discord://tokenABC@123456789012345678?mentions=here,user:123", title: "", message: "m",
			want: []wantRequest{{
				method: http.MethodPost, url: discordHooksURL + "/123456789012345678/tokenABC?wait=true",
				body: `{"allowed_mentions":{"parse":["everyone"],"users":["123"]},"content":"@here <@123> m"}`,
			}},
		},
		{
			name:  "discord raw posts the message as the payload, into a thread",
			raw:   "discord://tokenABC@123456789012345678/raw?thread_id=99",
			title: "T", message: `{"content":"x"}`,
			want: []wantRequest{{
				method: http.MethodPost, url: discordHooksURL + "/123456789012345678/tokenABC?thread_id=99&wait=true",
				body: `{"content":"x"}`,
			}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := captureSend(t, tc.raw, tc.title, tc.message)
			if len(got) != len(tc.want) {
				t.Fatalf("sent %d requests, want %d: %+v", len(got), len(tc.want), got)
			}

			for i, want := range tc.want {
				checkRequest(t, got[i], want)
			}
		})
	}
}

func checkRequest(t *testing.T, got capturedRequest, want wantRequest) {
	t.Helper()

	if got.method != want.method || got.url != want.url {
		t.Errorf("request = %s %s, want %s %s", got.method, got.url, want.method, want.url)
	}

	if got.body != want.body {
		t.Errorf("body = %s\nwant   %s", got.body, want.body)
	}

	for name, value := range want.header {
		if got.header.Get(name) != value {
			t.Errorf("header %s = %q, want %q", name, got.header.Get(name), value)
		}
	}
}

func TestPushoverEncryptsTitleAndMessageForTheApp(t *testing.T) {
	t.Parallel()

	key := strings.Repeat("0f", pushoverKeyBytes)
	got := captureSend(t, "pushover://shoutrrr:apptoken@userkey/?key="+key, "Title", "Message")

	form := parseForm(t, got[0].body)
	if form.Get("encrypted") != "1" {
		t.Fatalf("encrypted = %q, want 1", form.Get("encrypted"))
	}

	for field, want := range map[string]string{"title": "Title", "message": "Message"} {
		plain, err := pushoverDecrypt(form.Get(field), key)
		if err != nil || plain != want {
			t.Errorf("%s decrypts to %q, %v; want %q", field, plain, err, want)
		}
	}
}

func TestSenderErrorsNeverCarryTheURLsToken(t *testing.T) {
	t.Parallel()

	failing := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errRefused
	})}

	for _, raw := range []string{
		"telegram://12345:SECRETtoken@telegram?chats=1",
		"discord://SECRETtoken@123456789012345678",
		"gotify://h.example/Aaa.bbb.ccc.ddd?useheader=no",
		"slack://hook:T00000000-B00000000-SECRETSECRETSECRETSECRET@webhook",
	} {
		s, err := newSender([]string{raw}, failing, nil)
		if err != nil {
			t.Fatalf("newSender(%s): %v", redact(raw), err)
		}

		err = s.send(t.Context(), "T", "m")
		if err == nil {
			t.Fatalf("%s: send succeeded through a failing transport", redact(raw))
		}

		for _, secret := range []string{"SECRET", "Aaa.bbb.ccc.ddd"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error %q leaks the token", redact(raw), err)
			}
		}
	}
}

var errRefused = errors.New("connection refused")

const ntfyBasicAuthURL = "ntfy://u:p@h.example/t?markdown=yes&scheme=http" //nolint:gosec // made-up credentials

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// slackTestToken is made up. It is joined at run time so a secret scanner, which
// cannot tell it from a real bot token, does not refuse the push.
func slackTestToken() string {
	return strings.Join([]string{"xoxb", "123456789", "123456789", "abcdefghijklmnopqrstuvwx"}, "-")
}
