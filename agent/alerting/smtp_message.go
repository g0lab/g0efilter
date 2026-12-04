package alerting

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"mime"
	"slices"
	"strings"
	"time"
)

const (
	smtpPlainContent  = `text/plain; charset="UTF-8"`
	smtpHTMLContent   = `text/html; charset="UTF-8"`
	smtpMaxLine       = 998
	smtpFoldAt        = 78
	smtpEncodedFoldAt = 76
	smtpRandomBytes   = 8
)

// smtpUnfold joins folded lines, so no value can start a header of its own.
//
//nolint:gochecknoglobals // read-only replacer
var smtpUnfold = strings.NewReplacer(
	"\r\n ", " ", "\r\n\t", "\t",
	"\n ", " ", "\n\t", "\t",
	"\r ", " ", "\r\t", "\t",
)

// mail renders one message as shoutrrr did: sorted, folded headers and the alert
// as the body, or as both parts of a multipart/alternative with usehtml.
func (s *smtpService) mail(recipient smtpMailbox, subject, message string) (string, error) {
	var boundary string

	contentType := smtpPlainContent

	if s.useHTML {
		random, err := randomHex()
		if err != nil {
			return "", err
		}

		boundary = random
		contentType = "multipart/alternative; boundary=" + boundary
	}

	messageID, err := randomHex()
	if err != nil {
		return "", err
	}

	headers := map[string]string{
		"Subject":      mime.QEncoding.Encode("UTF-8", subject),
		"Date":         time.Now().Format(time.RFC1123Z),
		"To":           recipient.header,
		"From":         s.from.header,
		"Message-ID":   "<" + messageID + "@" + s.from.path[strings.LastIndexByte(s.from.path, '@')+1:] + ">",
		"MIME-version": "1.0",
		"Content-Type": contentType,
	}

	if !s.useHTML {
		headers["Content-Transfer-Encoding"] = "8bit"
	}

	var text strings.Builder

	for _, name := range slices.Sorted(maps.Keys(headers)) {
		text.WriteString(foldHeader(name, headers[name]) + "\n")
	}

	text.WriteString("\n")

	if !s.useHTML {
		text.WriteString(message)

		return text.String(), nil
	}

	for _, part := range []string{smtpPlainContent, smtpHTMLContent} {
		fmt.Fprintf(&text, "\n\n--%s\nContent-Type: %s\nContent-Transfer-Encoding: 8bit\n\n%s", boundary, part, message)
	}

	fmt.Fprintf(&text, "\n\n--%s--", boundary)

	return text.String(), nil
}

func randomHex() (string, error) {
	random := make([]byte, smtpRandomBytes)

	_, err := rand.Read(random)
	if err != nil {
		return "", fmt.Errorf("random: %w", err)
	}

	return hex.EncodeToString(random), nil
}

// foldHeader wraps a header at a space past the line limit, as RFC 5322 asks.
func foldHeader(name, value string) string {
	field := name + ": " + smtpUnfold.Replace(value)

	limit := smtpFoldAt
	if strings.Contains(field, "=?") {
		limit = smtpEncodedFoldAt
	}

	var folded strings.Builder

	remaining := field

	for len(remaining) > limit {
		at := foldPoint(remaining, limit)
		if at < 0 {
			if len(remaining) <= smtpMaxLine {
				break
			}

			folded.WriteString(remaining[:smtpMaxLine] + "\n")
			remaining = " " + remaining[smtpMaxLine:]

			continue
		}

		folded.WriteString(remaining[:at] + "\n")
		remaining = remaining[at:]
	}

	folded.WriteString(remaining)

	return folded.String()
}

// foldPoint finds the last space at or before limit, else the first after it.
func foldPoint(line string, limit int) int {
	first := strings.IndexFunc(line, isNotFoldingSpace)
	last := strings.LastIndexFunc(line, isNotFoldingSpace)

	for i := min(limit, last-1); i > first; i-- {
		if isFoldingSpace(line[i]) {
			return i
		}
	}

	for i := max(limit+1, first+1); i < last && i <= smtpMaxLine; i++ {
		if isFoldingSpace(line[i]) {
			return i
		}
	}

	return -1
}

func isFoldingSpace(c byte) bool {
	return c == ' ' || c == '\t'
}

func isNotFoldingSpace(r rune) bool {
	return r != ' ' && r != '\t'
}
