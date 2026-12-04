package alerting

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	pushoverEndpoint      = "https://api.pushover.net/1/messages.json"
	pushoverAccepted      = 1
	pushoverLowest        = -2
	pushoverEmergency     = 2
	pushoverKeyBytes      = 32
	pushoverDefaultRetry  = 15 * time.Minute
	pushoverDefaultExpire = time.Hour
	pushoverMinRetry      = 30 * time.Second
	pushoverMaxExpire     = 3 * time.Hour
)

var (
	errPushoverUser      = errors.New("user key missing or invalid")
	errPushoverToken     = errors.New("token missing from config")
	errPushoverKey       = errors.New("encryptionkey must be 64 hex characters")
	errPushoverPriority  = errors.New("priority must be from -2 to 2")
	errPushoverTimestamp = errors.New("timestamp must be a positive Unix time in seconds")
	errPushoverRetry     = errors.New("retry must be whole seconds and at least 30s")
	errPushoverExpire    = errors.New("expire must be whole seconds from 1s to 3h")
	errPushoverEmpty     = errors.New("message is empty")
	errPushoverRefused   = errors.New("pushover refused the message")
)

//nolint:gochecknoglobals // read-only option names
var pushoverKeys = keySet([]string{
	optTitle, "encryptionkey", "devices", optPriority, "timestamp", "retry", "expire",
}, map[string]string{"key": "encryptionkey"})

type pushoverService struct {
	client    *http.Client
	user      string
	token     string
	devices   string
	key       []byte
	retry     time.Duration
	expire    time.Duration
	timestamp int64
	priority  int64
}

type pushoverReply struct {
	Errors []string `json:"errors"`
	Status int      `json:"status"`
}

// parsePushover reads "pushover://shoutrrr:token@userkey/?devices=a,b&...".
func parsePushover(serviceURL *url.URL, via transport) (target, error) {
	password, _ := serviceURL.User.Password()

	service := &pushoverService{client: via.client, user: serviceURL.Host, token: password}

	opts, err := parseOptions(serviceURL.RawQuery, pushoverKeys)
	if err != nil {
		return target{}, err
	}

	err = service.setOptions(opts)
	if err != nil {
		return target{}, err
	}

	switch {
	case service.user == "" || !validHostToken(service.user):
		return target{}, errPushoverUser
	case service.token == "":
		return target{}, errPushoverToken
	default:
		return target{send: service.send}, nil
	}
}

func (p *pushoverService) setOptions(opts options) error {
	var err error

	p.devices = strings.Join(opts.list("devices", ","), ",")

	if hexKey := opts.text("encryptionkey", ""); hexKey != "" {
		p.key, err = hex.DecodeString(hexKey)
		if err != nil || len(p.key) != pushoverKeyBytes {
			return errPushoverKey
		}
	}

	p.priority, err = opts.integer(optPriority, 8, 0)
	if err != nil {
		return err
	}

	if p.priority < pushoverLowest || p.priority > pushoverEmergency {
		return errPushoverPriority
	}

	p.timestamp, err = opts.integer("timestamp", 64, 0)
	if err != nil {
		return err
	}

	if p.timestamp < 0 {
		return errPushoverTimestamp
	}

	return p.setRepeat(opts)
}

func (p *pushoverService) setRepeat(opts options) error {
	var err error

	p.retry, err = opts.duration("retry", 0)
	if err != nil {
		return err
	}

	if p.retry != 0 && (p.retry < pushoverMinRetry || p.retry%time.Second != 0) {
		return errPushoverRetry
	}

	p.expire, err = opts.duration("expire", 0)
	if err != nil {
		return err
	}

	if p.expire < 0 || p.expire > pushoverMaxExpire || p.expire%time.Second != 0 {
		return errPushoverExpire
	}

	return nil
}

func (p *pushoverService) send(ctx context.Context, title, message string) error {
	if message == "" {
		return errPushoverEmpty
	}

	form, err := p.form(title, message)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pushoverEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("create request: %w", redactURLError(err))
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	got, err := do(p.client, req)
	if got.code == 0 {
		return err
	}

	return pushoverResult(got, err == nil)
}

// pushoverResult accepts a 200 whose body is not JSON, as shoutrrr did.
func pushoverResult(got reply, complete bool) error {
	var decoded pushoverReply

	parsed := complete && unmarshalJSON(got.body, &decoded) == nil
	if got.code == http.StatusOK && (!parsed || decoded.Status == pushoverAccepted) {
		return nil
	}

	if parsed && len(decoded.Errors) > 0 {
		return fmt.Errorf("%w: %s: %q", errPushoverRefused, got.status, strings.Join(decoded.Errors, ", "))
	}

	return fmt.Errorf("%w: %s", errPushoverRefused, got.status)
}

func (p *pushoverService) form(title, message string) (url.Values, error) {
	var err error

	if p.key != nil {
		message, err = pushoverEncrypt(message, p.key)
		if err != nil {
			return nil, err
		}
	}

	form := url.Values{}
	form.Set("device", p.devices)
	form.Set("user", p.user)
	form.Set("token", p.token)
	form.Set("message", message)

	if title != "" {
		if p.key != nil {
			title, err = pushoverEncrypt(title, p.key)
			if err != nil {
				return nil, err
			}
		}

		form.Set(optTitle, title)
	}

	if p.key != nil {
		form.Set("encrypted", "1")
	}

	p.setPriority(form)

	return form, nil
}

func (p *pushoverService) setPriority(form url.Values) {
	form.Set(optPriority, strconv.FormatInt(p.priority, 10))

	if p.priority == pushoverEmergency {
		form.Set("retry", strconv.FormatInt(int64(cmp.Or(p.retry, pushoverDefaultRetry)/time.Second), 10))
		form.Set("expire", strconv.FormatInt(int64(cmp.Or(p.expire, pushoverDefaultExpire)/time.Second), 10))
	}

	if p.timestamp > 0 {
		form.Set("timestamp", strconv.FormatInt(p.timestamp, 10))
	}
}

// pushoverEncrypt is Pushover's end-to-end format: gzip, AES-256-CBC with PKCS#7
// padding, then HMAC-SHA256 over IV and ciphertext, base64 of IV|ciphertext|MAC.
func pushoverEncrypt(plaintext string, key []byte) (string, error) {
	var compressed bytes.Buffer

	writer, err := gzip.NewWriterLevel(&compressed, gzip.BestCompression)
	if err != nil {
		return "", fmt.Errorf("gzip: %w", err)
	}

	_, err = writer.Write([]byte(plaintext))
	if err != nil {
		return "", fmt.Errorf("gzip: %w", err)
	}

	err = writer.Close()
	if err != nil {
		return "", fmt.Errorf("gzip: %w", err)
	}

	padLen := aes.BlockSize - compressed.Len()%aes.BlockSize
	padded := append(compressed.Bytes(), bytes.Repeat([]byte{byte(padLen)}, padLen)...)

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("cipher: %w", err)
	}

	payload := make([]byte, aes.BlockSize, aes.BlockSize+len(padded)+sha256.Size)
	_, _ = rand.Read(payload) // crypto/rand.Read never fails, and panics if it cannot.

	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, payload).CryptBlocks(ciphertext, padded)

	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(payload)
	_, _ = mac.Write(ciphertext)

	payload = append(payload, ciphertext...)
	payload = append(payload, mac.Sum(nil)...)

	return base64.StdEncoding.EncodeToString(payload), nil
}
