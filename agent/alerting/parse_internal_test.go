package alerting

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

//nolint:funlen // one table row per refusal
func TestEachServiceRefusesAURLItCannotUse(t *testing.T) {
	t.Parallel()

	teamsHost := func(webhook string) string { return "teams://?host=" + url.QueryEscape(webhook) }

	tests := []struct {
		want error
		name string
		raw  string
	}{
		{errInsecureTLS, "ntfy never skips TLS verification", "ntfy://h.example/t?skiptlsverify=yes"},
		{errInsecureTLS, "nor under ntfy's deprecated key", "ntfy://h.example/t?disabletlsverification=yes"},
		{errInsecureTLS, "nor gotify", "gotify://h.example/Aaa.bbb.ccc.ddd?insecureskipverify=yes"},
		{errInsecureTLS, "nor generic", "generic://h.example/x?skiptlsverify=true"},
		{errInsecureTLS, "nor telegram", "telegram://1:a@telegram?chats=1&skiptlsverify=y"},
		{errInsecureTLS, "nor smtp", "smtp://h.example/?from=a@b.example&to=c@d.example&skiptlsverify=1"},
		{
			errSMTPOAuth2, "smtp cannot refresh an OAuth2 token",
			"smtp://h.example/?from=a@b.example&to=c@d.example&auth=OAuth2&clientid=c" +
				"&tokenurl=https://t.example&refreshtoken=r",
		},
		{errUnsupportedOption, "generic has no named templates", "generic://h.example/x?template=custom"},
		{errUnknownOption, "an unknown option fails", "ntfy://h.example/t?colour=red"},
		{errConflictingKeys, "two spellings of one key conflict", "gotify://h.example/Aaa.bbb.ccc.ddd?Title=a&title=b"},
		{errInvalidOption, "a flag must be yes or no", "gotify://h.example/Aaa.bbb.ccc.ddd?useheader=maybe"},
		{errInvalidOption, "a discord color is RGB", "discord://token@123456789012345678?color=0x1000000"},
		{errInvalidOption, "even one only checked", "discord://token@123456789012345678?colorWarn=0x1000000"},
		{errNtfyTopic, "ntfy needs a topic", "ntfy://h.example/"},
		{errNtfyTopic, "an ntfy base path cannot climb", "ntfy://h.example/../t"},
		{errNtfyScheme, "ntfy's scheme is http or https", "ntfy://h.example/t?scheme=ftp"},
		{errInvalidPort, "a port is 1 to 65535", "ntfy://h.example:99999/t"},
		{errGotifyClientToken, "gotify needs an application token", "gotify://h.example/Caa.bbb.ccc.ddd"},
		{errGotifyToken, "gotify checks the token's form", "gotify://h.example/Aaa!bb.ccc.ddd"},
		{errGotifyPriority, "gotify's priority is -2 to 10", "gotify://h.example/Aaa.bbb.ccc.ddd?priority=11"},
		{errGotifyExtras, "gotify's extras are a JSON object", "gotify://h.example/Aaa.bbb.ccc.ddd?extras=[1]"},
		{errPushoverToken, "pushover needs a token", "pushover://shoutrrr@userkey"},
		{errPushoverKey, "pushover's key is 32 bytes", "pushover://shoutrrr:t@u?key=" + strings.Repeat("ab", 31)},
		{errPushoverRetry, "pushover retries no faster than 30s", "pushover://shoutrrr:t@u?retry=10s"},
		{errTelegramToken, "telegram's token is id:secret", "telegram://x:a@telegram?chats=1"},
		{errTelegramChats, "telegram needs a chat", "telegram://1:a@telegram"},
		{errTelegramThread, "a telegram thread is a positive number", "telegram://1:a@telegram?chats=1:0"},
		{
			errTelegramAPIURL, "telegram's API URL holds no credentials",
			"telegram://1:a@telegram?chats=1&apiurl=https://u@x.example",
		},
		{errSlackToken, "slack checks the token", "slack://hook:short@webhook"},
		{
			errSlackSeparators, "slack's token parts share a separator",
			"slack://hook:T00000000-B00000000,XXXXXXXXXXXXXXXXXXXXXXXX@webhook",
		},
		{errTeamsHost, "teams needs the webhook", "teams://?title=x"},
		{errTeamsWebhookURL, "teams posts only to a workflow", teamsHost("https://evil.example.com/workflows/x?sig=1")},
		{errTeamsWebhookURL, "teams needs HTTPS", teamsHost("http://a.logic.azure.com/workflows/x?sig=1")},
		{errTeamsWebhookURL, "teams needs the signature", teamsHost("https://a.logic.azure.com/workflows/x")},
		{errDiscordWebhookID, "discord's webhook ID is a snowflake", "discord://t@abc"},
		{errDiscordToken, "discord needs a token", "discord://@123"},
		{errDiscordToken, "discord's token is one path segment", "discord://t%2Fx@123"},
		{errDiscordPath, "discord's only path is /raw", "discord://t@123/other"},
		{errDiscordThreadBoth, "discord takes a thread ID or a name", "discord://t@123?thread_id=1&thread_name=n"},
		{errDiscordMention, "discord checks each mention", "discord://t@123?mentions=bogus"},
		{errSMTPFrom, "smtp needs a sender", "smtp://h.example/?to=c@d.example"},
		{errSMTPTo, "smtp needs a recipient", "smtp://h.example/?from=a@b.example"},
		{errInvalidOption, "smtp's auth is a known method", "smtp://h.example/?from=a@b.example&to=c@d.example&auth=bogus"},
		{errUnsupportedService, "only generic takes a +scheme", "ntfy+http://h.example/t"},
		{errUnsupportedService, "an unknown service fails", "xmpp://user:pass@example.com"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := newSender([]string{tc.raw}, http.DefaultClient, nil)
			if !errors.Is(err, tc.want) {
				t.Fatalf("newSender(%s) = %v, want %v", redact(tc.raw), err, tc.want)
			}
		})
	}
}

// Of two aliases for one option the later in sorted order wins, as in shoutrrr,
// so a URL that worked before still sends the same thing.
func TestAliasesResolveInSortedOrder(t *testing.T) {
	t.Parallel()

	got := captureSend(t, "ntfy://h.example/t?delay=1&at=2&In=3", "T", "m")
	if delay := got[0].header.Get("Delay"); delay != "1" {
		t.Errorf("Delay = %q, want 1, the value of the last key in sorted order", delay)
	}
}

func TestOptionFlagsAndListsParseAsShoutrrrDid(t *testing.T) {
	t.Parallel()

	opts := options{"on": "Y", "off": "No", "list": ",a,,b,"}

	on, errOn := opts.flag("on", false)
	off, errOff := opts.flag("off", true)

	if !on || off || errOn != nil || errOff != nil {
		t.Errorf("flags = %v %v (%v %v), want true false", on, off, errOn, errOff)
	}

	if got := opts.list("list", ","); strings.Join(got, "|") != "a|b" {
		t.Errorf("list = %q, want [a b]", got)
	}
}

func TestOptionNumbersAndEnumsParseAsShoutrrrDid(t *testing.T) {
	t.Parallel()

	opts := options{"hex": "0x1F", "hash": "#ff", "neg": "-2", "enum": "markdownv2"}

	hexValue, _ := opts.integer("hex", 64, 0)
	hashValue, _ := opts.unsigned("hash", 10, 0)
	negValue, _ := opts.integer("neg", 8, 0)
	unset, _ := opts.integer("unset", 64, 7)

	if hexValue != 31 || hashValue != 255 || negValue != -2 || unset != 7 {
		t.Errorf("numbers = %d %d %d %d, want 31 255 -2 and the default 7", hexValue, hashValue, negValue, unset)
	}

	mode, err := opts.enum("enum", telegramModes, nil, 0)
	if mode != telegramModeMarkdownV2 || err != nil {
		t.Errorf("enum = %d, %v; want MarkdownV2", mode, err)
	}
}
