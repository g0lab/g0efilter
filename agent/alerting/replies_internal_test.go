package alerting

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

var errBadCiphertext = errors.New("ciphertext does not verify")

// Made-up tokens in the shape slack checks.
const (
	slackBotURL  = "slack://xoxb:123456789-123456789-abcdefghijklmnopqrstuvwx@C1"      //nolint:gosec // made up
	slackHookURL = "slack://hook:T00000000-B00000000-XXXXXXXXXXXXXXXXXXXXXXXX@webhook" //nolint:gosec // made up
)

func parseForm(t *testing.T, body string) url.Values {
	t.Helper()

	form, err := url.ParseQuery(body)
	if err != nil {
		t.Fatalf("parse form %q: %v", body, err)
	}

	return form
}

// pushoverDecrypt reverses pushoverEncrypt as the Pushover app does, checking the MAC first.
func pushoverDecrypt(encoded, hexKey string) (string, error) {
	key, _ := hex.DecodeString(hexKey)

	payload, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(payload) < aes.BlockSize+sha256.Size {
		return "", errBadCiphertext
	}

	iv, ciphertext, sum := payload[:aes.BlockSize], payload[aes.BlockSize:len(payload)-sha256.Size],
		payload[len(payload)-sha256.Size:]

	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(iv)
	_, _ = mac.Write(ciphertext)

	if !hmac.Equal(sum, mac.Sum(nil)) || len(ciphertext)%aes.BlockSize != 0 {
		return "", errBadCiphertext
	}

	block, _ := aes.NewCipher(key)
	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)
	plain = plain[:len(plain)-int(plain[len(plain)-1])]

	reader, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return "", errBadCiphertext
	}

	text, err := io.ReadAll(reader)

	return string(text), err
}

// Each service judges a reply as shoutrrr did, so an alert it reported as sent is
// still reported as sent, and a failure still fails.
func TestEachServiceJudgesItsReply(t *testing.T) { //nolint:funlen // one table row per reply
	t.Parallel()

	tests := []struct {
		name    string
		raw     string
		body    string
		status  int
		wantErr bool
	}{
		{
			name: "ntfy needs a JSON reply", raw: "ntfy://h.example/t",
			body: "not json", status: http.StatusOK, wantErr: true,
		},
		{
			name: "ntfy reports its error", raw: "ntfy://h.example/t",
			body: `{"error":"limit","code":42901}`, status: http.StatusTooManyRequests, wantErr: true,
		},
		{
			name: "gotify accepts an object", raw: "gotify://h.example/Aaa.bbb.ccc.ddd",
			body: `{"id":1}`, status: http.StatusOK, wantErr: false,
		},
		{
			name: "gotify reports its error", raw: "gotify://h.example/Aaa.bbb.ccc.ddd",
			body: `{"error":"Unauthorized"}`, status: http.StatusUnauthorized, wantErr: true,
		},
		{
			name: "pushover accepts a 200 that is not JSON", raw: "pushover://shoutrrr:t@u",
			body: "ok", status: http.StatusOK, wantErr: false,
		},
		{
			name: "pushover refuses a status other than 1", raw: "pushover://shoutrrr:t@u",
			body: `{"status":0,"errors":["bad"]}`, status: http.StatusOK, wantErr: true,
		},
		{
			name: "telegram needs ok", raw: "telegram://1:a@telegram?chats=1",
			body: `{"ok":false,"description":"chat not found"}`, status: http.StatusOK, wantErr: true,
		},
		{
			name: "telegram reports a 400", raw: "telegram://1:a@telegram?chats=1",
			body: `{"ok":false,"error_code":400}`, status: http.StatusBadRequest, wantErr: true,
		},
		{
			name: "slack API needs ok", raw: slackBotURL,
			body: `{"ok":false,"error":"x"}`, status: http.StatusOK, wantErr: true,
		},
		{
			name: "slack webhook accepts an empty body", raw: slackHookURL,
			body: "", status: http.StatusOK, wantErr: false,
		},
		{
			name: "slack webhook refuses any other body", raw: slackHookURL,
			body: "invalid_token", status: http.StatusOK, wantErr: true,
		},
		{
			name: "generic accepts any 2xx", raw: "generic://h.example/x",
			body: "", status: http.StatusNoContent, wantErr: false,
		},
		{
			name: "generic refuses a redirect it cannot follow", raw: "generic://h.example/x",
			body: "", status: http.StatusFound, wantErr: true,
		},
		{
			name: "teams accepts 202", raw: "teams://?host=https%3A%2F%2Fa.logic.azure.com%2Fworkflows%2Fx%3Fsig%3Ds",
			body: "", status: http.StatusAccepted, wantErr: false,
		},
		{
			name: "teams refuses 201", raw: "teams://?host=https%3A%2F%2Fa.logic.azure.com%2Fworkflows%2Fx%3Fsig%3Ds",
			body: "", status: http.StatusCreated, wantErr: true,
		},
		{
			name: "discord refuses a 400", raw: "discord://t@123",
			body: `{"message":"Invalid Form Body","code":50035}`, status: http.StatusBadRequest, wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			transport := &captureTransport{reply: func(*http.Request) (int, string) { return tc.status, tc.body }}

			s, err := newSender([]string{tc.raw}, &http.Client{Transport: transport}, nil)
			if err != nil {
				t.Fatalf("newSender: %v", err)
			}

			err = s.send(t.Context(), "T", "m")
			if (err != nil) != tc.wantErr {
				t.Errorf("send error = %v, want error %v", err, tc.wantErr)
			}
		})
	}
}

// A hostile server cannot make an alert hold more than maxResponseBody of its reply.
func TestRepliesAreReadOnlyUpToTheLimit(t *testing.T) {
	t.Parallel()

	huge := strings.Repeat("x", maxResponseBody+10)
	transport := &captureTransport{reply: func(*http.Request) (int, string) { return http.StatusOK, huge }}

	s, err := newSender([]string{"ntfy://h.example/t"}, &http.Client{Transport: transport}, nil)
	if err != nil {
		t.Fatalf("newSender: %v", err)
	}

	err = s.send(t.Context(), "T", "m")
	if !errors.Is(err, errResponseTooLarge) {
		t.Fatalf("send error = %v, want errResponseTooLarge", err)
	}
}

func TestTelegramRefusesAMessageOverItsLimit(t *testing.T) {
	t.Parallel()

	transport := &captureTransport{}

	s, err := newSender([]string{"telegram://1:a@telegram?chats=1"}, &http.Client{Transport: transport}, nil)
	if err != nil {
		t.Fatalf("newSender: %v", err)
	}

	err = s.send(t.Context(), "T", strings.Repeat("\U0001F600", telegramMaxLength/2))
	if !errors.Is(err, errTelegramTooLong) || len(transport.captured()) != 0 {
		t.Fatalf("send error = %v after %d requests, want errTelegramTooLong and none", err, len(transport.captured()))
	}
}
