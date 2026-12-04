package alerting

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const maxPort = 65535

// Option names and values that several services share.
const (
	optTitle         = "title"
	optColor         = "color"
	optPriority      = "priority"
	optDelay         = "delay"
	optDisableTLS    = "disabletls"
	optSkipTLSVerify = "skiptlsverify"
	schemeHTTP       = "http"
	schemeHTTPS      = "https"
	enumNone         = "None"
	optIcon          = "icon"
)

var (
	errInvalidQuery      = errors.New("invalid query")
	errUnknownOption     = errors.New("unknown option")
	errConflictingKeys   = errors.New("option given twice")
	errInvalidOption     = errors.New("invalid option value")
	errUnsupportedOption = errors.New("option not supported")
	errInsecureTLS       = errors.New("skiptlsverify is not supported: TLS is always verified")
	errInvalidHost       = errors.New("invalid host")
	errInvalidPort       = errors.New("invalid port")
)

// options holds the query options a service URL set, by canonical name. Values
// never reach an error message: some are tokens.
type options map[string]string

// parseOptions reads a query as shoutrrr did: keys ignore case, unknown keys fail, one
// key spelled twice conflicts, and of two aliases the later in sorted order wins.
func parseOptions(rawQuery string, known map[string]string) (options, error) {
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, errInvalidQuery
	}

	return readOptions(query, known)
}

func readOptions(query url.Values, known map[string]string) (options, error) {
	opts := options{}
	spelled := map[string]string{}

	for _, key := range slices.Sorted(maps.Keys(query)) {
		lower := strings.ToLower(key)

		name, ok := known[lower]
		if !ok {
			return nil, fmt.Errorf("%w %q", errUnknownOption, key)
		}

		if first, seen := spelled[lower]; seen {
			return nil, fmt.Errorf("%w: %q and %q", errConflictingKeys, first, key)
		}

		spelled[lower] = key
		opts[name] = query.Get(key)
	}

	return opts, nil
}

func keySet(names []string, aliases map[string]string) map[string]string {
	known := make(map[string]string, len(names)+len(aliases))

	for _, name := range names {
		known[strings.ToLower(name)] = name
	}

	for alias, name := range aliases {
		known[strings.ToLower(alias)] = name
	}

	return known
}

func (o options) text(name, fallback string) string {
	value, ok := o[name]
	if !ok {
		return fallback
	}

	return value
}

func (o options) flag(name string, fallback bool) (bool, error) {
	value, ok := o[name]
	if !ok {
		return fallback, nil
	}

	switch strings.ToLower(value) {
	case "true", "1", "yes", "y":
		return true, nil
	case "false", "0", "no", "n":
		return false, nil
	default:
		return false, fmt.Errorf("%w: %s must be yes or no", errInvalidOption, name)
	}
}

// list drops empty items, so "a,,b" and a trailing separator name two.
func (o options) list(name, separator string) []string {
	value := o[name]
	if value == "" {
		return nil
	}

	return nonEmpty(strings.Split(value, separator))
}

// integer reads base 10, or base 16 after a 0x or # prefix.
func (o options) integer(name string, bits int, fallback int64) (int64, error) {
	value, ok := o[name]
	if !ok {
		return fallback, nil
	}

	digits, base := numberBase(value, 10)

	number, err := strconv.ParseInt(digits, base, bits)
	if err != nil {
		return 0, fmt.Errorf("%w: %s must be a whole number", errInvalidOption, name)
	}

	return number, nil
}

func (o options) unsigned(name string, base int, fallback uint64) (uint64, error) {
	value, ok := o[name]
	if !ok {
		return fallback, nil
	}

	digits, base := numberBase(value, base)

	number, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %s must be a positive number", errInvalidOption, name)
	}

	return number, nil
}

func (o options) duration(name string, fallback time.Duration) (time.Duration, error) {
	value, ok := o[name]
	if !ok {
		return fallback, nil
	}

	parsed, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%w: %s must be a duration such as 30s", errInvalidOption, name)
	}

	return parsed, nil
}

// enum matches names case-insensitively, then the aliases; it returns the index.
func (o options) enum(name string, names []string, aliases map[string]int, fallback int) (int, error) {
	value, ok := o[name]
	if !ok {
		return fallback, nil
	}

	for index, candidate := range names {
		if strings.EqualFold(value, candidate) {
			return index, nil
		}
	}

	for alias, index := range aliases {
		if strings.EqualFold(value, alias) {
			return index, nil
		}
	}

	return 0, fmt.Errorf("%w: %s must be one of %s", errInvalidOption, name, strings.Join(names, ", "))
}

// refuseInsecure turns down skiptlsverify, which shoutrrr honored: a notification
// carries a token, so it is never sent to a server whose certificate fails.
func (o options) refuseInsecure() error {
	insecure, err := o.flag(optSkipTLSVerify, false)
	if err != nil {
		return err
	}

	if insecure {
		return errInsecureTLS
	}

	return nil
}

func numberBase(value string, fallback int) (string, int) {
	if digits, ok := strings.CutPrefix(value, "#"); ok {
		return digits, 16
	}

	if len(value) > 1 && value[0] == '0' && (value[1] == 'x' || value[1] == 'X') {
		return value[2:], 16
	}

	return value, fallback
}

func isASCIILower(c rune) bool { return 'a' <= c && c <= 'z' }

func isASCIIUpper(c rune) bool { return 'A' <= c && c <= 'Z' }

func isASCIIDigit(c rune) bool { return '0' <= c && c <= '9' }

func isASCIIAlnum(c rune) bool { return isASCIILower(c) || isASCIIUpper(c) || isASCIIDigit(c) }

func allASCII(value string, allowed func(rune) bool) bool {
	for i := range len(value) {
		if value[i] >= utf8.RuneSelf || !allowed(rune(value[i])) {
			return false
		}
	}

	return true
}

func nonEmpty(values []string) []string {
	return slices.DeleteFunc(values, func(value string) bool { return value == "" })
}

//nolint:gochecknoglobals // read-only byte table
var hostTokenBytes = func() [256]bool {
	var table [256]bool

	for c := range table {
		table[c] = 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			strings.IndexByte(`-._~!$&'()*+,;=<>"%`, byte(c)) >= 0
	}

	return table
}()

// validHostToken allows what shoutrrr did in a host or key: URL host bytes and
// any non-ASCII.
func validHostToken(token string) bool {
	for i := range len(token) {
		if c := token[i]; c < utf8.RuneSelf && !hostTokenBytes[c] {
			return false
		}
	}

	return true
}

func splitHost(authority string) (string, string, error) {
	host, port, err := splitAuthority(authority)
	if err != nil {
		return "", "", err
	}

	if port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number < 1 || number > maxPort {
			return "", "", errInvalidPort
		}
	}

	return host, port, nil
}

func splitAuthority(authority string) (string, string, error) {
	if rest, bracketed := strings.CutPrefix(authority, "["); bracketed {
		host, rest, found := strings.Cut(rest, "]")
		if !found || !isIPv6(host) {
			return "", "", errInvalidHost
		}

		if rest == "" {
			return host, "", nil
		}

		port, found := strings.CutPrefix(rest, ":")
		if !found {
			return "", "", errInvalidHost
		}

		return host, port, nil
	}

	host, port, _ := strings.Cut(authority, ":")
	if strings.Contains(port, ":") || !validHostToken(host) {
		return "", "", errInvalidHost
	}

	return host, port, nil
}

func isIPv6(host string) bool {
	if !strings.Contains(host, ":") {
		return false
	}

	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is6() {
		return false
	}

	zone := addr.Zone()
	for i := range len(zone) {
		if c := zone[i]; c != ' ' && c != ':' && !hostTokenBytes[c] {
			return false
		}
	}

	return true
}

func joinHost(host, port string) string {
	if port != "" {
		return net.JoinHostPort(host, port)
	}

	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}

	return host
}

func validPathSegment(value string) bool {
	return value != "" && value != "." && value != ".." && !strings.Contains(value, "/")
}

// validPathSegments refuses a "." or ".." segment, which would climb the path.
func validPathSegments(path string) bool {
	for segment := range strings.SplitSeq(path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}

	return true
}
