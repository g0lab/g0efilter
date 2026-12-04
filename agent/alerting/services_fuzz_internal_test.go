package alerting

import (
	"net/http"
	"strings"
	"testing"
)

const fuzzSecret = "s3cr3tPASSWORD"

// Any NOTIFICATION_URLS entry is parsed without a panic, and a refusal never
// echoes the URL's credentials into the log.
func FuzzParseService(f *testing.F) {
	for _, seed := range []struct {
		scheme            uint8
		host, path, query string
	}{
		{0, "123456789012345678", "raw", "mentions=here,user:1&thread_name=x"},
		{1, "example.com", "hook", "template=json&$a=1&@b=2&__title=3"},
		{2, "h.example", "sub/Aaa.bbb.ccc.ddd", "extras=%7B%22a%22%3A1%7D&priority=0x5"},
		{3, "ntfy.sh", "base/topic", "actions=a;b&priority=urgent&scheme=http"},
		{4, "userkey", "", "key=" + strings.Repeat("ab", 32) + "&retry=30s"},
		{5, "webhook", "", "icon=https://x.example&color=good"},
		{6, "mail.example.com:2525", "", "from=a@b.example&to=c+d@e.example&auth=Login"},
		{7, "", "", "host=https%3A%2F%2Fa.logic.azure.com%2Fworkflows%2Fx%3Fsig%3Ds"},
		{8, "telegram", "", "chats=1,@c,2:3&parsemode=MarkdownV2&apiurl=https://t.example"},
		{9, "example.com", "x", "disabletls=yes"},
	} {
		f.Add(seed.scheme, seed.host, seed.path, seed.query)
	}

	schemes := []string{
		"discord", "generic", "gotify", "ntfy", "pushover", "slack", "smtp", "teams", "telegram", "generic+http",
	}

	f.Fuzz(func(t *testing.T, scheme uint8, host, path, query string) {
		raw := schemes[int(scheme)%len(schemes)] + "://user:" + fuzzSecret + "@" + host + "/" + path + "?" + query

		_, err := parseService(raw, transport{client: http.DefaultClient})
		if err == nil || strings.Contains(host+path+query, fuzzSecret) {
			return
		}

		if strings.Contains(err.Error(), fuzzSecret) {
			t.Fatalf("parseService(%q) error leaks the password: %v", raw, err)
		}
	})
}
