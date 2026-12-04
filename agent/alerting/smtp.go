package alerting

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	smtpDefaultPort    = 25
	smtpImplicitTLS    = 465
	smtpDefaultTimeout = 10 * time.Second
	smtpDefaultClient  = "localhost"
)

const (
	smtpAuthUnknown = iota
	smtpAuthNone
	smtpAuthPlain
	smtpAuthCRAMMD5
	smtpAuthOAuth2
	smtpAuthLogin
)

const (
	smtpEncAuto = iota
	smtpEncNone
	smtpEncExplicitTLS
	smtpEncImplicitTLS
)

var (
	errSMTPHost       = errors.New("host missing or invalid")
	errSMTPFrom       = errors.New("fromaddress missing or invalid")
	errSMTPTo         = errors.New("toaddresses missing or invalid")
	errSMTPNoStartTLS = errors.New("server does not support STARTTLS")
	errSMTPPlaintext  = errors.New("refusing to send credentials over an unencrypted connection")
	errSMTPHostName   = errors.New("wrong host name")
	errSMTPChallenge  = errors.New("unexpected server challenge")
	errSMTPOAuth2     = errors.New("OAuth2 token refresh is not supported: put a current access token in the password")
)

//nolint:gochecknoglobals // read-only option names
var smtpKeys = keySet([]string{
	"fromaddress", "fromname", "subject", "clienthost", "clientid", "clientsecret", "refreshtoken", "tokenurl",
	"toaddresses", "scopes", "auth", "encryption", "timeout", "usestarttls", "usehtml", "requirestarttls",
	optSkipTLSVerify,
}, map[string]string{"from": "fromaddress", optTitle: "subject", "to": "toaddresses", "starttls": "usestarttls"})

//nolint:gochecknoglobals // read-only enum names
var smtpAuthNames = []string{"Unknown", enumNone, "Plain", "CRAMMD5", "OAuth2", "Login"}

//nolint:gochecknoglobals // read-only enum names
var smtpEncNames = []string{"Auto", enumNone, "ExplicitTLS", "ImplicitTLS"}

type smtpMailbox struct {
	path   string
	header string
}

type smtpService struct {
	dial            dialFunc
	host            string
	username        string
	password        string
	clientHost      string
	from            smtpMailbox
	to              []smtpMailbox
	timeout         time.Duration
	auth            int
	encryption      int
	port            uint16
	useStartTLS     bool
	requireStartTLS bool
	useHTML         bool
}

// parseSMTP reads "smtp://[user:pass@]host[:port]/?fromaddress=&toaddresses=&...".
func parseSMTP(serviceURL *url.URL, via transport) (target, error) {
	password, _ := serviceURL.User.Password()

	service := &smtpService{dial: via.dial, username: serviceURL.User.Username(), password: password}

	err := service.setHost(serviceURL.Host)
	if err != nil {
		return target{}, err
	}

	opts, err := parseOptions(serviceURL.RawQuery, smtpKeys)
	if err != nil {
		return target{}, err
	}

	err = service.setOptions(opts)
	if err != nil {
		return target{}, err
	}

	err = service.setMailboxes(opts)
	if err != nil {
		return target{}, err
	}

	return target{send: service.send, budget: service.timeout}, nil
}

func (s *smtpService) setHost(authority string) error {
	host, port, err := splitHost(authority)
	if err != nil {
		return fmt.Errorf("host: %w", err)
	}

	if host == "" || !validHostToken(host) && !isIPv6(host) {
		return errSMTPHost
	}

	s.host = host
	s.port = smtpDefaultPort

	if port != "" {
		number, _ := strconv.ParseUint(port, 10, 16) // splitHost checked it.
		s.port = uint16(number)
	}

	return nil
}

func (s *smtpService) setOptions(opts options) error {
	err := opts.refuseInsecure()
	if err != nil {
		return err
	}

	// The grants need an OAuth2 client, which this sender does not carry.
	for _, name := range []string{"clientid", "clientsecret", "refreshtoken", "tokenurl", "scopes"} {
		if strings.TrimSpace(opts.text(name, "")) != "" {
			return fmt.Errorf("%w: %w", errUnsupportedOption, errSMTPOAuth2)
		}
	}

	s.clientHost = opts.text("clienthost", smtpDefaultClient)
	if s.clientHost == "" {
		s.clientHost = smtpDefaultClient
	}

	s.timeout, err = opts.duration("timeout", smtpDefaultTimeout)
	if err != nil {
		return err
	}

	if s.timeout <= 0 {
		s.timeout = smtpDefaultTimeout
	}

	return s.setModes(opts)
}

func (s *smtpService) setModes(opts options) error {
	var err error

	s.auth, err = opts.enum("auth", smtpAuthNames, nil, smtpAuthUnknown)
	if err != nil {
		return err
	}

	if s.auth == smtpAuthUnknown {
		s.auth = smtpAuthNone
		if s.username != "" {
			s.auth = smtpAuthPlain
		}
	}

	s.encryption, err = opts.enum("encryption", smtpEncNames, nil, smtpEncAuto)
	if err != nil {
		return err
	}

	s.useStartTLS, err = opts.flag("usestarttls", true)
	if err != nil {
		return err
	}

	s.useHTML, err = opts.flag("usehtml", false)
	if err != nil {
		return err
	}

	s.requireStartTLS, err = opts.flag("requirestarttls", false)

	return err
}

// setMailboxes parses each address once, here, so a send cannot fail on one.
func (s *smtpService) setMailboxes(opts options) error {
	fromAddress := restorePlusAddress(strings.TrimSpace(opts.text("fromaddress", "")))

	from, err := mail.ParseAddress(fromAddress)
	if fromAddress == "" || err != nil {
		return errSMTPFrom
	}

	if name := opts.text("fromname", ""); name != "" {
		from.Name = name
	}

	s.from = newSMTPMailbox(from)

	for _, address := range opts.list("toaddresses", ",") {
		address = restorePlusAddress(strings.TrimSpace(address))
		if address == "" {
			continue
		}

		recipient, err := mail.ParseAddress(address)
		if err != nil {
			return fmt.Errorf("%w: recipient %d", errSMTPTo, len(s.to)+1)
		}

		s.to = append(s.to, newSMTPMailbox(recipient))
	}

	if len(s.to) == 0 {
		return errSMTPTo
	}

	return nil
}

func newSMTPMailbox(address *mail.Address) smtpMailbox {
	bare := (&mail.Address{Address: address.Address}).String()

	header := bare
	if address.Name != "" {
		header = address.String()
	}

	return smtpMailbox{path: bare[1 : len(bare)-1], header: header}
}

// restorePlusAddress undoes the query decoding that turned a "+" in an address's
// local part into a space.
func restorePlusAddress(address string) string {
	start := strings.LastIndex(address, "<")

	end := strings.LastIndex(address, ">")
	if start >= 0 && end > start {
		return address[:start+1] + restorePlus(strings.TrimSpace(address[start+1:end])) + address[end:]
	}

	return restorePlus(address)
}

func restorePlus(spec string) string {
	local, domain, found := strings.Cut(spec, "@")
	if !found || !strings.Contains(local, " ") {
		return spec
	}

	return strings.ReplaceAll(local, " ", "+") + "@" + domain
}

func (s *smtpService) implicitTLS() bool {
	return s.encryption == smtpEncImplicitTLS || s.encryption == smtpEncAuto && s.port == smtpImplicitTLS
}

func (s *smtpService) tlsConfig() *tls.Config {
	return &tls.Config{ServerName: s.host, MinVersion: tls.VersionTLS12}
}

func (s *smtpService) send(ctx context.Context, title, message string) error {
	client, stop, err := s.connect(ctx)
	if err != nil {
		return err
	}

	defer stop()
	defer func() { _ = client.Close() }()

	err = s.handshake(client)
	if err != nil {
		return err
	}

	var errs []error

	for i, recipient := range s.to {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())

			break
		}

		if i > 0 {
			err = client.Reset()
			if err != nil {
				errs = append(errs, fmt.Errorf("reset session: %w", err))

				break
			}
		}

		err = s.deliver(client, recipient, title, message)
		if err != nil {
			errs = append(errs, fmt.Errorf("recipient %d: %w", i+1, err))
		}
	}

	return errors.Join(append(errs, s.quit(ctx, client))...)
}

// connect dials through the marked dialer and bounds the whole session by ctx.
func (s *smtpService) connect(ctx context.Context) (*smtp.Client, func() bool, error) {
	dial := s.dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}

	conn, err := dial(ctx, "tcp", net.JoinHostPort(s.host, strconv.FormatUint(uint64(s.port), 10)))
	if err != nil {
		return nil, nil, fmt.Errorf("connect: %w", err)
	}

	if s.implicitTLS() {
		tlsConn := tls.Client(conn, s.tlsConfig())

		err = tlsConn.HandshakeContext(ctx)
		if err != nil {
			_ = conn.Close()

			return nil, nil, fmt.Errorf("connect: %w", err)
		}

		conn = tlsConn
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })

	client, err := smtp.NewClient(conn, s.host)
	if err != nil {
		stop()

		_ = conn.Close()

		return nil, nil, fmt.Errorf("start session: %w", err)
	}

	return client, stop, nil
}

func (s *smtpService) handshake(client *smtp.Client) error {
	err := client.Hello(s.ehloName())
	if err != nil {
		return fmt.Errorf("handshake: %w", err)
	}

	err = s.startTLS(client)
	if err != nil {
		return err
	}

	auth := s.mechanism()
	if auth == nil {
		return nil
	}

	err = client.Auth(auth)
	if err != nil {
		return fmt.Errorf("authenticate: %w", err)
	}

	return nil
}

func (s *smtpService) ehloName() string {
	if s.clientHost != "auto" {
		return s.clientHost
	}

	hostname, err := os.Hostname()
	if err != nil {
		return smtpDefaultClient
	}

	return hostname
}

// startTLS upgrades when the server offers it; it continues in plain text only
// when requirestarttls is off, and then credentials still refuse to go out.
func (s *smtpService) startTLS(client *smtp.Client) error {
	if !s.useStartTLS || s.implicitTLS() {
		return nil
	}

	supported, _ := client.Extension("StartTLS")
	if !supported {
		if s.requireStartTLS {
			return errSMTPNoStartTLS
		}

		return nil
	}

	err := client.StartTLS(s.tlsConfig())
	if err != nil {
		return fmt.Errorf("start TLS: %w", err)
	}

	return nil
}

func (s *smtpService) mechanism() smtp.Auth {
	switch s.auth {
	case smtpAuthPlain:
		return smtp.PlainAuth("", s.username, s.password, s.host)
	case smtpAuthCRAMMD5:
		return smtp.CRAMMD5Auth(s.username, s.password)
	case smtpAuthOAuth2:
		return &smtpOAuth2{username: s.username, token: s.password, host: s.host}
	case smtpAuthLogin:
		return &smtpLogin{username: s.username, password: s.password, host: s.host}
	default:
		return nil
	}
}

func (s *smtpService) deliver(client *smtp.Client, recipient smtpMailbox, subject, message string) error {
	err := client.Mail(s.from.path)
	if err != nil {
		return fmt.Errorf("set sender: %w", err)
	}

	err = client.Rcpt(recipient.path)
	if err != nil {
		return fmt.Errorf("set recipient: %w", err)
	}

	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("open data: %w", err)
	}

	mailText, err := s.mail(recipient, subject, message)
	if err != nil {
		_ = writer.Close()

		return err
	}

	_, err = writer.Write([]byte(mailText))
	if err != nil {
		_ = writer.Close()

		return fmt.Errorf("write message: %w", err)
	}

	err = writer.Close()
	if err != nil {
		return fmt.Errorf("close data: %w", err)
	}

	return nil
}

// quit ends the session; a short reply after delivery is ignored, as some servers
// drop the connection on QUIT. A canceled session is past its deadline already.
func (s *smtpService) quit(ctx context.Context, client *smtp.Client) error {
	if ctx.Err() == nil {
		err := client.Quit()
		if err != nil && !strings.Contains(err.Error(), "short response") {
			return fmt.Errorf("close session: %w", err)
		}
	}

	return nil
}

// smtpLogin is the LOGIN mechanism, which net/smtp lacks.
type smtpLogin struct {
	username string
	password string
	host     string
	step     int
}

func (a *smtpLogin) Start(server *smtp.ServerInfo) (string, []byte, error) {
	err := checkSMTPServer(server, a.host)
	if err != nil {
		return "", nil, err
	}

	a.step = 0

	return "LOGIN", nil, nil
}

func (a *smtpLogin) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}

	a.step++

	switch a.step {
	case 1:
		return []byte(a.username), nil
	case 2:
		return []byte(a.password), nil
	default:
		return nil, errSMTPChallenge
	}
}

// smtpOAuth2 is XOAUTH2 with a static access token.
type smtpOAuth2 struct {
	username string
	token    string
	host     string
}

func (a *smtpOAuth2) Start(server *smtp.ServerInfo) (string, []byte, error) {
	err := checkSMTPServer(server, a.host)
	if err != nil {
		return "", nil, err
	}

	return "XOAUTH2", []byte("user=" + a.username + "\x01auth=Bearer " + a.token + "\x01\x01"), nil
}

func (a *smtpOAuth2) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return []byte{}, nil
	}

	return nil, nil
}

// checkSMTPServer applies net/smtp's own rule for PLAIN to the mechanisms it lacks.
func checkSMTPServer(server *smtp.ServerInfo, host string) error {
	if !server.TLS && !slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, server.Name) {
		return errSMTPPlaintext
	}

	if server.Name != host {
		return errSMTPHostName
	}

	return nil
}
