package alerting

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
)

// fakeSMTP is a server on 127.0.0.1 that accepts any mail and hands over each
// session's client lines when it ends; extensions are the EHLO lines it offers.
type fakeSMTP struct {
	sessions   chan string
	addr       string
	extensions []string
}

func startFakeSMTP(t *testing.T, extensions ...string) *fakeSMTP {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	server := &fakeSMTP{sessions: make(chan string, 4), addr: listener.Addr().String(), extensions: extensions}

	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			go server.serve(conn)
		}
	}()

	return server
}

func (f *fakeSMTP) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	var transcript strings.Builder

	defer func() { f.sessions <- transcript.String() }()

	reader := bufio.NewReader(conn)
	_, _ = fmt.Fprint(conn, "220 fake\r\n")

	for data := false; ; {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}

		transcript.WriteString(line)

		if data {
			if line == ".\r\n" {
				data = false
				_, _ = fmt.Fprint(conn, "250 queued\r\n")
			}

			continue
		}

		reply, done := f.reply(strings.ToUpper(strings.TrimSpace(line)))
		_, _ = fmt.Fprint(conn, reply)
		data = reply == "354 go\r\n"

		if done {
			return
		}
	}
}

func (f *fakeSMTP) reply(command string) (string, bool) {
	switch {
	case strings.HasPrefix(command, "EHLO"):
		lines := append([]string{"fake"}, f.extensions...)
		for i := range lines[:len(lines)-1] {
			lines[i] = "250-" + lines[i]
		}

		lines[len(lines)-1] = "250 " + lines[len(lines)-1]

		return strings.Join(lines, "\r\n") + "\r\n", false
	case strings.HasPrefix(command, "DATA"):
		return "354 go\r\n", false
	case strings.HasPrefix(command, "QUIT"):
		return "221 bye\r\n", true
	default:
		return "250 ok\r\n", false
	}
}

// session waits for the next session to end and returns its client lines.
func (f *fakeSMTP) session(t *testing.T) string {
	t.Helper()

	select {
	case session := <-f.sessions:
		return session
	case <-t.Context().Done():
		t.Fatal("no SMTP session ended")

		return ""
	}
}

// sendSMTP sends one alert through a URL whose host the dialer maps to the fake server.
func sendSMTP(t *testing.T, server *fakeSMTP, query, title, message string) error {
	t.Helper()

	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.addr)
	}

	s, err := newSender([]string{"smtp://" + query}, http.DefaultClient, dial)
	if err != nil {
		t.Fatalf("newSender: %v", err)
	}

	return s.send(t.Context(), title, message)
}

func TestSMTPDeliversToEachRecipientWithSortedHeaders(t *testing.T) {
	t.Parallel()

	server := startFakeSMTP(t)

	err := sendSMTP(t, server, "mail.example.com:2525/?fromaddress=alerts@example.com&fromname=Filter"+
		"&toaddresses=a@example.com,b+tag@example.com&auth=None&clienthost=agent1", "Blocked", "line one\nline two")
	if err != nil {
		t.Fatalf("send: %v", err)
	}

	session := server.session(t)
	for _, want := range []string{
		"EHLO agent1\r\n",
		"MAIL FROM:<alerts@example.com>",
		"RCPT TO:<a@example.com>",
		"RSET\r\n",
		"RCPT TO:<b+tag@example.com>",
		"Content-Transfer-Encoding: 8bit\r\nContent-Type: text/plain; charset=\"UTF-8\"\r\nDate: ",
		"\r\nFrom: \"Filter\" <alerts@example.com>\r\nMIME-version: 1.0\r\nMessage-ID: <",
		"@example.com>\r\nSubject: Blocked\r\nTo: <a@example.com>\r\n\r\nline one\r\nline two\r\n.\r\n",
	} {
		if !strings.Contains(session, want) {
			t.Errorf("session lacks %q:\n%s", want, session)
		}
	}
}

// A title or name cannot add a header of its own, such as a Bcc.
func TestSMTPHeadersCannotBeInjected(t *testing.T) {
	t.Parallel()

	server := startFakeSMTP(t)

	err := sendSMTP(t, server, "mail.example.com/?fromaddress=a@example.com&fromname=x%0D%0ABcc:%20evil@example.com"+
		"&toaddresses=b@example.com&auth=None", "x\r\nBcc: evil@example.com", "m")
	if err != nil {
		t.Fatalf("send: %v", err)
	}

	for line := range strings.SplitSeq(server.session(t), "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), "bcc:") {
			t.Fatalf("an injected header reached the server: %q", line)
		}
	}
}

func TestSMTPWithHTMLSendsBothParts(t *testing.T) {
	t.Parallel()

	server := startFakeSMTP(t)

	err := sendSMTP(t, server, "mail.example.com/?from=a@example.com&to=b@example.com&auth=None&usehtml=yes", "T", "m")
	if err != nil {
		t.Fatalf("send: %v", err)
	}

	session := server.session(t)
	if !strings.Contains(session, "Content-Type: multipart/alternative; boundary=") ||
		strings.Count(session, "Content-Transfer-Encoding: 8bit\r\n\r\nm") != 2 || !strings.Contains(session, "--\r\n.\r\n") {
		t.Errorf("session is not a two-part alternative:\n%s", session)
	}
}

func TestSMTPRequireStartTLSRefusesAServerWithoutIt(t *testing.T) {
	t.Parallel()

	server := startFakeSMTP(t)

	query := "mail.example.com/?from=a@example.com&to=b@example.com&auth=None&requirestarttls=yes"

	err := sendSMTP(t, server, query, "T", "m")
	if !errors.Is(err, errSMTPNoStartTLS) || strings.Contains(server.session(t), "MAIL FROM") {
		t.Fatalf("send = %v, want errSMTPNoStartTLS before any mail", err)
	}
}

// Credentials never cross a connection STARTTLS did not encrypt.
func TestSMTPNeverSendsCredentialsInPlainText(t *testing.T) {
	t.Parallel()

	for _, auth := range []string{"Plain", "Login", "OAuth2"} {
		t.Run(auth, func(t *testing.T) {
			t.Parallel()

			server := startFakeSMTP(t, "AUTH PLAIN LOGIN XOAUTH2 CRAM-MD5")

			query := "user:SECRETpass@mail.example.com/?from=a@example.com&to=b@example.com&auth=" + auth

			err := sendSMTP(t, server, query, "T", "m")

			session := server.session(t)
			if err == nil || strings.Contains(session, "AUTH") {
				t.Fatalf("send = %v, session:\n%s\nwant a refusal before AUTH", err, session)
			}
		})
	}
}
