package alerting

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	telegramAPI       = "https://api.telegram.org"
	telegramMaxLength = 4096
	telegramPerChat   = 10 * time.Second
)

const (
	telegramModeNone = iota
	telegramModeMarkdown
	telegramModeHTML
	telegramModeMarkdownV2
)

var (
	errTelegramToken    = errors.New("invalid telegram token")
	errTelegramChats    = errors.New("no channels defined in config")
	errTelegramThread   = errors.New("invalid telegram thread ID")
	errTelegramAPIURL   = errors.New("invalid telegram API URL")
	errTelegramTooLong  = errors.New("message exceeds the max length")
	errTelegramFailed   = errors.New("telegram API reported a failure")
	errTelegramNoReason = errors.New("telegram API reported a failure without an error description")
)

//nolint:gochecknoglobals // read-only option names
var telegramKeys = keySet([]string{
	optTitle, "apiurl", "chats", "parsemode", "preview", "notification", optSkipTLSVerify,
}, map[string]string{"channels": "chats"})

//nolint:gochecknoglobals // read-only enum names
var telegramModes = []string{enumNone, "Markdown", "HTML", "MarkdownV2"}

//nolint:gochecknoglobals // read-only replacer
var telegramMarkdownV2 = strings.NewReplacer(
	`\`, `\\`,
	"_", `\_`, "*", `\*`, "[", `\[`, "]", `\]`, "(", `\(`, ")", `\)`,
	"~", `\~`, "`", "\\`", ">", `\>`, "#", `\#`, "+", `\+`, "-", `\-`,
	"=", `\=`, "|", `\|`, "{", `\{`, "}", `\}`, ".", `\.`, "!", `\!`,
)

type telegramChat struct {
	thread *int
	label  string
	id     string
}

type telegramService struct {
	client       *http.Client
	token        string
	apiURL       string
	chats        []telegramChat
	mode         int
	preview      bool
	notification bool
}

//nolint:tagliatelle // the Bot API's own field names
type telegramPayload struct {
	ThreadID            *int                `json:"message_thread_id,omitzero"`
	Text                string              `json:"text"`
	ChatID              string              `json:"chat_id"`
	ParseMode           string              `json:"parse_mode,omitempty"`
	LinkPreviewOptions  telegramLinkPreview `json:"link_preview_options,omitzero"`
	DisableNotification bool                `json:"disable_notification"`
}

//nolint:tagliatelle // the Bot API's own field names
type telegramLinkPreview struct {
	IsDisabled bool `json:"is_disabled,omitzero"`
}

//nolint:tagliatelle // the Bot API's own field names
type telegramReply struct {
	Description string `json:"description"`
	ErrorCode   int    `json:"error_code"`
	OK          bool   `json:"ok"`
}

// parseTelegram reads "telegram://botid:secret@telegram?chats=id,@channel,id:thread".
func parseTelegram(serviceURL *url.URL, via transport) (target, error) {
	password, _ := serviceURL.User.Password()

	token := serviceURL.User.Username() + ":" + password
	if !validTelegramToken(token) {
		return target{}, errTelegramToken
	}

	opts, err := parseOptions(serviceURL.RawQuery, telegramKeys)
	if err != nil {
		return target{}, err
	}

	err = opts.refuseInsecure()
	if err != nil {
		return target{}, err
	}

	service := &telegramService{client: via.client, token: token}

	err = service.setOptions(opts)
	if err != nil {
		return target{}, err
	}

	return target{send: service.send, budget: telegramPerChat * time.Duration(len(service.chats))}, nil
}

func validTelegramToken(token string) bool {
	botID, secret, _ := strings.Cut(token, ":")

	return botID != "" && secret != "" && allASCII(botID, isASCIIDigit) &&
		allASCII(secret, func(c rune) bool { return isASCIIAlnum(c) || c == '_' || c == '-' })
}

func (t *telegramService) setOptions(opts options) error {
	var err error

	t.mode, err = opts.enum("parsemode", telegramModes, nil, telegramModeNone)
	if err != nil {
		return err
	}

	t.preview, err = opts.flag("preview", true)
	if err != nil {
		return err
	}

	t.notification, err = opts.flag("notification", true)
	if err != nil {
		return err
	}

	t.apiURL = opts.text("apiurl", "")

	err = validateTelegramAPI(t.apiURL)
	if err != nil {
		return err
	}

	return t.setChats(opts.list("chats", ","))
}

// setChats reads each chat as "id" or "id:thread".
func (t *telegramService) setChats(chats []string) error {
	if len(chats) == 0 {
		return errTelegramChats
	}

	for _, chat := range chats {
		id, thread, found := strings.Cut(chat, ":")
		if !found {
			t.chats = append(t.chats, telegramChat{label: chat, id: chat})

			continue
		}

		threadID, err := strconv.Atoi(thread)
		if err != nil || threadID < 1 {
			return fmt.Errorf("%w: chat %d", errTelegramThread, len(t.chats)+1)
		}

		t.chats = append(t.chats, telegramChat{thread: &threadID, label: chat, id: id})
	}

	return nil
}

func validateTelegramAPI(rawURL string) error {
	if rawURL == "" {
		return nil
	}

	apiURL, err := url.Parse(rawURL)

	switch {
	case err != nil:
		return fmt.Errorf("%w: the URL does not parse", errTelegramAPIURL)
	case apiURL.Scheme != schemeHTTP && apiURL.Scheme != schemeHTTPS:
		return fmt.Errorf("%w: the scheme must be http or https", errTelegramAPIURL)
	case apiURL.Hostname() == "":
		return fmt.Errorf("%w: the URL has no host", errTelegramAPIURL)
	default:
		return validateTelegramBase(apiURL, rawURL)
	}
}

// validateTelegramBase keeps the API URL a bare base the bot token is appended to.
func validateTelegramBase(apiURL *url.URL, rawURL string) error {
	if apiURL.User != nil {
		return fmt.Errorf("%w: the URL cannot hold userinfo", errTelegramAPIURL)
	}

	if apiURL.RawQuery != "" || apiURL.ForceQuery || strings.Contains(rawURL, "#") {
		return fmt.Errorf("%w: the URL cannot hold a query or a fragment", errTelegramAPIURL)
	}

	_, _, err := splitHost(apiURL.Host)
	if err != nil {
		return fmt.Errorf("%w: %w", errTelegramAPIURL, err)
	}

	return nil
}

// send posts to each chat in turn, giving each at least telegramPerChat.
func (t *telegramService) send(ctx context.Context, title, message string) error {
	if t.tooLong(title, message) {
		return errTelegramTooLong
	}

	payload := t.payload(title, message)

	var errs []error

	for i, chat := range t.chats {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())

			break
		}

		chatCtx, cancel := shareDeadline(ctx, len(t.chats)-i, telegramPerChat)
		err := t.sendChat(chatCtx, payload, chat)

		cancel()

		if err != nil {
			errs = append(errs, fmt.Errorf("chat %q: %w", chat.label, err))
		}
	}

	return errors.Join(errs...)
}

// tooLong counts as Telegram does, in UTF-16 units; parsed text is left to the API.
func (t *telegramService) tooLong(title, message string) bool {
	if t.mode != telegramModeNone {
		return false
	}

	length := utf16Length(message)
	if title != "" {
		length += utf16Length(title) + 1
	}

	return length > telegramMaxLength
}

func utf16Length(text string) int {
	length := 0
	for _, r := range text {
		length += max(1, utf16.RuneLen(r))
	}

	return length
}

// payload bolds a title, switching plain text to HTML to do it.
func (t *telegramService) payload(title, message string) telegramPayload {
	payload := telegramPayload{
		LinkPreviewOptions:  telegramLinkPreview{IsDisabled: !t.preview},
		Text:                message,
		DisableNotification: !t.notification,
	}

	mode := t.mode

	if title != "" {
		if mode == telegramModeNone {
			mode = telegramModeHTML
			message = html.EscapeString(message)
		}

		payload.Text = telegramTitled(title, message, mode)
	}

	if mode != telegramModeNone {
		payload.ParseMode = telegramModes[mode]
	}

	return payload
}

func telegramTitled(title, message string, mode int) string {
	switch mode {
	case telegramModeMarkdownV2:
		return "*" + telegramMarkdownV2.Replace(title) + "*\n" + message
	case telegramModeMarkdown:
		return telegramLegacyMarkdown(title, message)
	default:
		return "<b>" + html.EscapeString(title) + "</b>\n" + message
	}
}

// telegramLegacyMarkdown bolds each run between asterisks, which legacy Markdown
// cannot escape inside an entity.
func telegramLegacyMarkdown(title, message string) string {
	var text strings.Builder

	for next := strings.IndexByte(title, '*'); next >= 0; next = strings.IndexByte(title, '*') {
		if next > 0 {
			text.WriteString("*" + title[:next] + "*")
		}

		text.WriteString(`\*`)

		title = title[next+1:]
	}

	if title != "" {
		text.WriteString("*" + title + "*")
	}

	text.WriteString("\n" + message)

	return text.String()
}

func (t *telegramService) sendChat(ctx context.Context, payload telegramPayload, chat telegramChat) error {
	payload.ChatID = chat.id
	payload.ThreadID = chat.thread

	data, err := marshalJSON(payload)
	if err != nil {
		return err
	}

	endpoint := strings.TrimSuffix(cmp.Or(t.apiURL, telegramAPI), "/") + "/bot" + t.token + "/sendMessage"

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("create request: %w", redactURLError(err))
	}

	req.Header.Set("Content-Type", contentTypeJSON)

	var reply telegramReply

	err = doJSON(t.client, req, &reply)
	if err != nil {
		var failure telegramReply
		if errorReply(err, &failure) && (failure.ErrorCode != 0 || failure.Description != "") {
			return fmt.Errorf("%w: %w: %q (%d)", err, errTelegramFailed, failure.Description, failure.ErrorCode)
		}

		return err
	}

	if !reply.OK {
		if reply.ErrorCode != 0 || reply.Description != "" {
			return fmt.Errorf("%w: %q (%d)", errTelegramFailed, reply.Description, reply.ErrorCode)
		}

		return errTelegramNoReason
	}

	return nil
}

// shareDeadline gives one of left remaining sends an even share of the time left,
// but at least floor.
func shareDeadline(ctx context.Context, left int, floor time.Duration) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return ctx, func() {}
	}

	remaining := time.Until(deadline)

	share := max(remaining/time.Duration(left), floor)
	if share >= remaining {
		return ctx, func() {}
	}

	return context.WithTimeout(ctx, share)
}
