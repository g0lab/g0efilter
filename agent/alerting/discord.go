package alerting

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	discordHooksURL       = "https://discord.com/api/v10/webhooks"
	discordDefaultColor   = 0x50D9ff
	discordMaxColor       = 0xFFFFFF
	discordChunkSize      = 2000
	discordTotalSize      = 6000
	discordMaxEmbeds      = 10
	discordMaxTitle       = 256
	discordMaxDescription = 4096
	discordMaxThreadName  = 100
	discordMaxMentionIDs  = 100
	discordSearchRunes    = 100
)

var (
	errDiscordWebhookID  = errors.New("webhook ID must be a Discord snowflake")
	errDiscordToken      = errors.New("token missing or invalid")
	errDiscordPath       = errors.New("path must be empty or /raw")
	errDiscordThreadID   = errors.New("thread_id must be a Discord snowflake")
	errDiscordThreadBoth = errors.New("set thread_id or thread_name, not both")
	errDiscordThreadName = errors.New("thread_name is longer than 100 characters")
	errDiscordMention    = errors.New("mentions must be everyone, here, user:ID or role:ID")
	errDiscordTooMany    = errors.New("more than 100 user or role mentions")
	errDiscordEmpty      = errors.New("message is empty")
	errDiscordThreadLost = errors.New("the created thread was not reported, so later parts were not sent")
)

//nolint:gochecknoglobals // read-only option names
var discordKeys = keySet([]string{
	optTitle, "username", "avatar", "thread_id", "thread_name", "mentions",
	optColor, "colorError", "colorWarn", "colorInfo", "colorDebug", "splitLines", "json",
}, map[string]string{"avatarurl": "avatar"})

type discordService struct {
	client     *http.Client
	webhookID  string
	token      string
	threadID   string
	threadName string
	username   string
	avatar     string
	mentions   discordMentions
	color      uint
	splitLines bool
	json       bool
}

// discordMentions are pings prepended to the first message, and the only ones
// Discord may parse; every other mention in an alert stays inert.
type discordMentions struct {
	text    string
	allowed discordAllowed
}

type discordAllowed struct {
	Parse []string `json:"parse"`
	Users []string `json:"users,omitempty"`
	Roles []string `json:"roles,omitempty"`
}

//nolint:tagliatelle // Discord's own field names
type discordPayload struct {
	ThreadName      string          `json:"thread_name,omitempty"`
	AllowedMentions *discordAllowed `json:"allowed_mentions,omitzero"`
	Content         string          `json:"content,omitempty"`
	Username        string          `json:"username,omitempty"`
	AvatarURL       string          `json:"avatar_url,omitempty"`
	Embeds          []discordEmbed  `json:"embeds,omitempty"`
}

type discordEmbed struct {
	Title   string `json:"title,omitempty"`
	Content string `json:"description,omitempty"`
	Color   uint   `json:"color,omitzero"`
}

// discordSend carries what one alert's requests share: a created thread moves
// later parts into it, and mentions ping only once.
type discordSend struct {
	postURL       string
	threadID      string
	threadName    string
	mentions      discordMentions
	multiple      bool
	threadUnknown bool
}

// parseDiscord reads "discord://token@webhookid[/raw]?...".
func parseDiscord(serviceURL *url.URL, via transport) (target, error) {
	service := &discordService{
		client:    via.client,
		webhookID: strings.TrimSpace(serviceURL.Host),
		token:     strings.TrimSpace(serviceURL.User.Username()),
	}

	if serviceURL.Path != "" && serviceURL.Path != "/raw" {
		return target{}, errDiscordPath
	}

	opts, err := parseOptions(serviceURL.RawQuery, discordKeys)
	if err != nil {
		return target{}, err
	}

	err = service.setOptions(opts, serviceURL.Path == "/raw")
	if err != nil {
		return target{}, err
	}

	err = service.validate()
	if err != nil {
		return target{}, err
	}

	return target{send: service.send, budget: discordMaxRetryTime}, nil
}

// discordColor reads an RGB color, refusing at start one Discord would reject on every send.
func discordColor(opts options, name string, fallback uint64) (uint, error) {
	color, err := opts.unsigned(name, 16, fallback)
	if err != nil {
		return 0, err
	}

	if color > discordMaxColor {
		return 0, fmt.Errorf("%w: %s must be an RGB color, at most 0xFFFFFF", errInvalidOption, name)
	}

	return uint(color), nil
}

func (d *discordService) setOptions(opts options, raw bool) error {
	var err error

	d.username = opts.text("username", "")
	d.avatar = opts.text("avatar", "")
	d.threadID = strings.TrimSpace(opts.text("thread_id", ""))
	d.threadName = strings.TrimSpace(opts.text("thread_name", ""))

	d.color, err = discordColor(opts, optColor, discordDefaultColor)
	if err != nil {
		return err
	}

	// Alerts carry no level, so these colors are read only to refuse a bad one.
	for _, name := range []string{"colorError", "colorWarn", "colorInfo", "colorDebug"} {
		_, err = discordColor(opts, name, 0)
		if err != nil {
			return err
		}
	}

	d.splitLines, err = opts.flag("splitLines", true)
	if err != nil {
		return err
	}

	d.json, err = opts.flag("json", raw)
	if err != nil {
		return err
	}

	d.mentions, err = parseDiscordMentions(opts.list("mentions", ","))

	return err
}

func (d *discordService) validate() error {
	switch {
	case !isSnowflake(d.webhookID):
		return errDiscordWebhookID
	case !validPathSegment(d.token):
		return errDiscordToken
	case d.threadID != "" && !isSnowflake(d.threadID):
		return errDiscordThreadID
	case d.threadID != "" && d.threadName != "":
		return errDiscordThreadBoth
	case utf8.RuneCountInString(d.threadName) > discordMaxThreadName:
		return errDiscordThreadName
	default:
		return nil
	}
}

func isSnowflake(id string) bool {
	_, err := strconv.ParseUint(id, 10, 64)

	return err == nil
}

func parseDiscordMentions(mentions []string) (discordMentions, error) {
	var (
		set    discordMentions
		tokens []string
	)

	for _, mention := range mentions {
		mention = strings.TrimSpace(mention)
		if mention == "" {
			continue
		}

		token, err := set.allowed.add(mention)
		if err != nil {
			return discordMentions{}, err
		}

		if !slices.Contains(tokens, token) {
			tokens = append(tokens, token)
		}
	}

	if len(set.allowed.Users) > discordMaxMentionIDs || len(set.allowed.Roles) > discordMaxMentionIDs {
		return discordMentions{}, errDiscordTooMany
	}

	set.text = strings.Join(tokens, " ")

	return set, nil
}

// add allows one mention and returns the text that pings it.
func (a *discordAllowed) add(mention string) (string, error) {
	kind, id, _ := strings.Cut(mention, ":")

	switch {
	case strings.EqualFold(mention, "everyone"), strings.EqualFold(mention, "here"):
		if !slices.Contains(a.Parse, "everyone") {
			a.Parse = append(a.Parse, "everyone")
		}

		return "@" + strings.ToLower(mention), nil
	case strings.EqualFold(kind, "user") && isSnowflake(id):
		if !slices.Contains(a.Users, id) {
			a.Users = append(a.Users, id)
		}

		return "<@" + id + ">", nil
	case strings.EqualFold(kind, "role") && isSnowflake(id):
		if !slices.Contains(a.Roles, id) {
			a.Roles = append(a.Roles, id)
		}

		return "<@&" + id + ">", nil
	default:
		return "", errDiscordMention
	}
}

func (d *discordService) postURL(threadID string) string {
	postURL := discordHooksURL + "/" + d.webhookID + "/" + url.PathEscape(d.token) + "?"
	if threadID != "" {
		postURL += "thread_id=" + threadID + "&"
	}

	return postURL + "wait=true"
}

func (d *discordService) send(ctx context.Context, title, message string) error {
	if message == "" {
		return errDiscordEmpty
	}

	if d.json {
		_, err := d.post(ctx, d.postURL(d.threadID), []byte(message), nil)

		return err
	}

	items := discordItems(message, d.splitLines)
	if len(items) == 0 {
		return errDiscordEmpty
	}

	state := &discordSend{
		postURL:    d.postURL(d.threadID),
		threadID:   d.threadID,
		threadName: d.threadName,
		mentions:   d.mentions,
	}

	batches := discordBatches(items, title)
	if len(batches) <= 1 {
		return d.sendPayload(ctx, state, d.firstPayload(items, title))
	}

	state.multiple = true

	var errs []error

	for _, batch := range batches {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())

			break
		}

		err := d.sendPayload(ctx, state, d.embedPayload(batch, title))
		if err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// firstPayload sends a single untitled line as plain content, if its mentions fit.
func (d *discordService) firstPayload(items []string, title string) discordPayload {
	text := items[0]
	asContent := len(items) == 1 && title == "" && utf8.RuneCountInString(text) <= discordChunkSize

	fits := d.mentions.text == "" ||
		utf8.RuneCountInString(d.mentions.text)+1+utf8.RuneCountInString(text) <= discordChunkSize
	if asContent && fits {
		return discordPayload{Content: text}
	}

	return d.embedPayload(items, title)
}

func (d *discordService) embedPayload(items []string, title string) discordPayload {
	embeds := make([]discordEmbed, 0, min(discordMaxEmbeds, len(items)))
	for _, item := range items[:min(discordMaxEmbeds, len(items))] {
		embeds = append(embeds, discordEmbed{Content: ellipsis(item, discordMaxDescription), Color: d.color})
	}

	embeds[0].Title = ellipsis(title, discordMaxTitle)

	remaining := discordTotalSize
	for i := range embeds {
		if over := embedLength(embeds[i]) - max(remaining, 0); over > 0 {
			embeds[i].Content = ellipsis(embeds[i].Content, utf8.RuneCountInString(embeds[i].Content)-over)
		}

		remaining = max(remaining-embedLength(embeds[i]), 0)
	}

	return discordPayload{Embeds: embeds}
}

func embedLength(embed discordEmbed) int {
	return utf8.RuneCountInString(embed.Title) + utf8.RuneCountInString(embed.Content)
}

func (d *discordService) sendPayload(ctx context.Context, state *discordSend, payload discordPayload) error {
	if state.threadUnknown {
		return errDiscordThreadLost
	}

	payload.Username = d.username
	payload.AvatarURL = d.avatar
	payload.ThreadName = state.threadName
	state.mentions.apply(&payload)

	data, err := marshalJSON(payload)
	if err != nil {
		return err
	}

	var created *discordCreated
	if state.threadName != "" && state.multiple {
		created = &discordCreated{}
	}

	mayHaveCreated, err := d.post(ctx, state.postURL, data, created)
	if mayHaveCreated {
		d.finishRequest(state, created)
	}

	return err
}

// finishRequest stops a later part pinging again or creating a second thread.
func (d *discordService) finishRequest(state *discordSend, created *discordCreated) {
	state.mentions = discordMentions{}
	state.threadName = ""

	if created == nil {
		return
	}

	if !isSnowflake(created.ChannelID) {
		state.threadUnknown = true

		return
	}

	state.threadID = created.ChannelID
	state.postURL = d.postURL(state.threadID)
}

func (m *discordMentions) apply(payload *discordPayload) {
	if m.text == "" {
		payload.AllowedMentions = &discordAllowed{}

		return
	}

	allowed := m.allowed
	payload.AllowedMentions = &allowed

	if payload.Content == "" {
		payload.Content = m.text
	} else {
		payload.Content = m.text + " " + payload.Content
	}
}

// discordItems splits an alert into embeds: one per non-blank line, or chunks
// broken at a space or newline.
func discordItems(message string, splitLines bool) []string {
	if !splitLines {
		return discordChunks(message)
	}

	var items []string

	for line := range strings.SplitSeq(message, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) != "" {
			items = append(items, ellipsis(line, discordMaxDescription))
		}
	}

	return items
}

func discordChunks(message string) []string {
	var items []string

	for {
		chunks, omitted := partitionMessage(message)
		for _, chunk := range chunks {
			if strings.TrimSpace(chunk) != "" {
				items = append(items, chunk)
			}
		}

		if omitted == 0 {
			return items
		}

		runes := []rune(message)
		message = string(runes[len(runes)-omitted:])
	}
}

// partitionMessage cuts up to nine chunks of discordChunkSize runes, ending each at a
// nearby space or newline when it can, and returns how many runes it left over.
func partitionMessage(input string) ([]string, int) {
	runes := []rune(input)
	if input == "" {
		return nil, len(runes)
	}

	var chunks []string

	offset := 0
	total := min(len(runes), discordTotalSize)

	for range discordMaxEmbeds - 1 {
		end := offset + discordChunkSize
		next := end

		if end >= total {
			end, next = total, total
		} else {
			for r := range discordSearchRunes {
				if c := runes[end-r]; c == '\n' || c == ' ' {
					end, next = end-r, end-r+1

					break
				}
			}
		}

		chunks = append(chunks, string(runes[offset:end]))
		offset = next

		if offset >= total {
			break
		}
	}

	return chunks, len(runes) - offset
}

// discordBatches groups embeds into requests of at most ten, within the total
// size Discord allows beside the title.
func discordBatches(items []string, title string) [][]string {
	budget := discordTotalSize - utf8.RuneCountInString(ellipsis(title, discordMaxTitle))

	var (
		batches [][]string
		total   int
	)

	batch := make([]string, 0, discordMaxEmbeds)

	for _, item := range items {
		length := utf8.RuneCountInString(ellipsis(item, discordMaxDescription))
		if len(batch) == discordMaxEmbeds || len(batch) > 0 && total+length > budget {
			batches = append(batches, batch)
			batch, total = make([]string, 0, discordMaxEmbeds), 0
		}

		batch = append(batch, item)
		total += length
	}

	if len(batch) > 0 {
		batches = append(batches, batch)
	}

	return batches
}
