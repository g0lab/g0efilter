package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"go.yaml.in/yaml/v4"
)

var (
	errInvalidGrant       = errors.New("invalid grant")
	errGrantsFileTooLarge = errors.New("grants file too large")
	errGrantsFileDocs     = errors.New("grants file holds more than one YAML document")
	errGrantsFileGrant    = errors.New("grants file grant")
)

const (
	// MaxGrantsFileSize bounds what a grants file writer can make the agent read.
	MaxGrantsFileSize = 1 << 20
	// MaxGrantsFileGrants bounds how many grants a grants file may hold.
	MaxGrantsFileGrants = 1000
	// MaxGrantsFileLifetime bounds how far ahead a grants file grant may expire.
	MaxGrantsFileLifetime = 24 * time.Hour
)

// GrantsFile is the YAML shape of a grants file: grants and when they stop.
type GrantsFile struct {
	Grants []GrantEntry `yaml:"grants"`
	// ValidUntil, an RFC 3339 time, stops every grant in the file then unless the
	// file is rewritten first; a relay sets it from the grant set it last verified.
	ValidUntil string `yaml:"validUntil,omitempty"`
}

// ReadGrants reads a grants file kept apart from the policy, returning its grants
// and the SHA-256 of its bytes. A missing file holds no grants.
func ReadGrants(file string) ([]Grant, string, error) {
	data, err := readGrantsFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", nil
	}

	if err != nil {
		return nil, "", err
	}

	hash := hashBytes(data)

	// SECURITY: a grants file is written by a less trusted party than the policy,
	// such as an approval relay, so it is decoded strictly: any key but grants
	// (an allowlist, a runtime block) is an error rather than quietly ignored.
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var doc GrantsFile

	err = dec.Decode(&doc)
	if errors.Is(err, io.EOF) {
		return nil, hash, nil
	}

	if err != nil {
		return nil, hash, fmt.Errorf("parse grants file: %w", err)
	}

	var extra GrantsFile
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return nil, hash, errGrantsFileDocs
	}

	grants, err := validateGrants(slog.Default(), file, doc.Grants)
	if err == nil {
		err = boundFileGrants(grants, time.Now())
	}

	if err == nil {
		err = applyValidUntil(grants, doc.ValidUntil)
	}

	if err != nil {
		return nil, hash, err
	}

	return grants, hash, nil
}

// applyValidUntil gives each grant the file's validUntil, if it has one.
func applyValidUntil(grants []Grant, validUntil string) error {
	validUntil = strings.TrimSpace(validUntil)
	if validUntil == "" {
		return nil
	}

	until, err := time.Parse(time.RFC3339, validUntil)
	if err != nil {
		return fmt.Errorf("%w: validUntil must be an RFC 3339 time: %w", errGrantsFileGrant, err)
	}

	for i := range grants {
		grants[i].Until = until
	}

	return nil
}

// SECURITY: a grants file's writer is trusted less than the policy's, so the
// agent bounds what it may grant whatever wrote it: one protocol and port per
// grant (a bare host would open every port), a lifetime of at most a day, and
// a fixed number of grants.
func boundFileGrants(grants []Grant, now time.Time) error {
	if len(grants) > MaxGrantsFileGrants {
		return fmt.Errorf("%w: %d grants, at most %d", errGrantsFileGrant, len(grants), MaxGrantsFileGrants)
	}

	for _, g := range grants {
		if !g.Rule.Constrained() {
			return fmt.Errorf("%w %s: name a protocol and port, as tcp/%s:443", errGrantsFileGrant, g.Entry, g.Entry)
		}

		if g.Expires.After(now.Add(MaxGrantsFileLifetime)) {
			return fmt.Errorf("%w %s: expires more than %s ahead", errGrantsFileGrant, g.Entry, MaxGrantsFileLifetime)
		}
	}

	return nil
}

// HashGrantsFile returns the SHA-256 of a grants file as ReadGrants reads it, or
// an error when it cannot be read; a missing file hashes to "".
func HashGrantsFile(file string) (string, error) {
	data, err := readGrantsFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}

	if err != nil {
		return "", err
	}

	return hashBytes(data), nil
}

func hashBytes(data []byte) string {
	sum := sha256.Sum256(data)

	return hex.EncodeToString(sum[:])
}

func readGrantsFile(file string) ([]byte, error) {
	cleanPath := filepath.Clean(file)
	if strings.Contains(cleanPath, "..") {
		return nil, fmt.Errorf("%w: %s", errPathTraversalNotAllowed, file)
	}

	// SECURITY: non-blocking, so a FIFO put in the file's place cannot stall the
	// watcher in open; the type check below then refuses it.
	f, err := os.OpenFile(cleanPath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open grants file: %w", err)
	}

	defer func() { _ = f.Close() }()

	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat grants file: %w", err)
	}

	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", errNotRegularFile, cleanPath)
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxGrantsFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read grants file: %w", err)
	}

	if len(data) > MaxGrantsFileSize {
		return nil, fmt.Errorf("%w: over %d bytes", errGrantsFileTooLarge, MaxGrantsFileSize)
	}

	return data, nil
}

// GrantEntry is the YAML shape of a temporary allowlist entry.
type GrantEntry struct {
	Entry   string `yaml:"entry"`
	Expires string `yaml:"expires"`
}

// Grant is a validated temporary allowlist domain entry that lapses at Expires,
// or sooner at Until when that is set.
type Grant struct {
	Entry   string
	Rule    DomainRule
	Expires time.Time
	// Until is its grants file's validUntil; zero when nothing stops it early.
	Until time.Time
}

// Lapses is when the grant stops admitting: Expires, or Until if that is sooner.
func (g Grant) Lapses() time.Time {
	if !g.Until.IsZero() && g.Until.Before(g.Expires) {
		return g.Until
	}

	return g.Expires
}

// LapsedEarly reports whether the grant has lapsed at now by Until alone, before
// its own expiry: its grants file was not rewritten in time.
func (g Grant) LapsedEarly(now time.Time) bool {
	return !g.Until.IsZero() && !g.Until.After(now) && g.Expires.After(now)
}

// validateGrants keeps grants that have already lapsed: whether a grant is in
// force is decided against the clock when it is applied, not when it is read.
func validateGrants(lg *slog.Logger, file string, entries []GrantEntry) ([]Grant, error) {
	grants := make([]Grant, 0, len(entries))

	for _, e := range entries {
		grant, err := parseGrant(e)
		if err != nil {
			lg.Error("policy.validation_error",
				"component", "policy",
				"file", file,
				"field", "grant",
				"value", e.Entry,
				"err", err,
			)

			return nil, fmt.Errorf("grant validation failed: %w", err)
		}

		grants = append(grants, grant)
	}

	if len(grants) == 0 {
		return nil, nil
	}

	return grants, nil
}

// ParseGrantEntry validates a grant entry as the agent applies it: one exact ASCII
// host, optionally with a protocol and port.
func ParseGrantEntry(entry string) (DomainRule, error) {
	rule, err := ParseDomainRule(strings.TrimSpace(entry))
	if err != nil {
		return DomainRule{}, err
	}

	err = exactName(rule.Pattern)
	if err != nil {
		return DomainRule{}, err
	}

	return rule, nil
}

func parseGrant(e GrantEntry) (Grant, error) {
	entry := strings.TrimSpace(e.Entry)

	rule, err := ParseGrantEntry(entry)
	if err != nil {
		return Grant{}, err
	}

	expires, err := time.Parse(time.RFC3339, strings.TrimSpace(e.Expires))
	if err != nil {
		return Grant{}, fmt.Errorf("%w: %s: expires must be an RFC 3339 time: %w", errInvalidGrant, entry, err)
	}

	return Grant{Entry: entry, Rule: rule, Expires: expires}, nil
}

// SECURITY: grants are written by machines from requests a workload can
// influence, so each one names a single ASCII host: no wildcard, regex or
// IDN that could cover more, or look like more, than the name approved.
func exactName(pattern string) error {
	if IsRegexPattern(pattern) || strings.Contains(pattern, "*") {
		return fmt.Errorf("%w (not an exact name): %s", errInvalidGrant, pattern)
	}

	for _, r := range pattern {
		if r > 0x7f {
			return fmt.Errorf("%w (non-ASCII name): %s", errInvalidGrant, pattern)
		}
	}

	// The domain parser allows one trailing dot; a second would name a different
	// string from the one a never list or an approver checked.
	if strings.HasSuffix(pattern, ".") {
		return fmt.Errorf("%w (trailing dot): %s", errInvalidGrant, pattern)
	}

	for label := range strings.SplitSeq(strings.ToLower(pattern), ".") {
		if strings.HasPrefix(label, "xn--") {
			return fmt.Errorf("%w (IDN label): %s", errInvalidGrant, pattern)
		}
	}

	return nil
}
