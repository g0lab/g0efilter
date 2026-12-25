package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/g0lab/g0efilter/grants/internal/client"
	"github.com/g0lab/g0efilter/grants/internal/wire"
)

const adminTimeout = 30 * time.Second

func publicKey(key ed25519.PrivateKey) ed25519.PublicKey {
	pub, _ := key.Public().(ed25519.PublicKey)

	return pub
}

// runRequest asks for a host and waits; the exit code says how it ended.
func runRequest(ctx context.Context, args []string, std streams, _ Build) (int, error) {
	fs := flags("request", std.err)
	addr := relayFlag(fs)
	port := fs.Int("port", 443, "port")
	protocol := fs.String("protocol", "tcp", "tcp or udp")
	minutes := fs.Int("minutes", 0, "minutes wanted; the approver may allow less")
	reason := fs.String("reason", "", "why the task needs this host (required)")
	wait := fs.Duration("wait", defaultWait, "longest to wait for a decision (RELAY_WAIT)")

	err := setFromEnv(fs, "wait", "RELAY_WAIT")
	if err != nil {
		return ExitError, err
	}

	err = parse(fs, args)
	if err != nil || fs.NArg() != 1 || strings.TrimSpace(*reason) == "" {
		_, _ = fmt.Fprintln(std.err, "usage: g0efilter-grants request [-port N] [-minutes N] -reason TEXT HOST")

		return ExitUsage, errUsage
	}

	st, err := ask(ctx, *addr, wire.Request{
		Host: fs.Arg(0), Port: *port, Protocol: *protocol, Minutes: *minutes, Reason: *reason,
	}, *wait, std.err)
	if err != nil {
		return ExitError, err
	}

	err = json.NewEncoder(std.out).Encode(st)
	if err != nil {
		return ExitError, fmt.Errorf("request: %w", err)
	}

	return exitCode(st), nil
}

func exitCode(st wire.RequestStatus) int {
	switch {
	case st.Status == wire.StatusApproved && st.InForce:
		return ExitOK
	case st.Status == wire.StatusPending, st.Status == wire.StatusApproved:
		return ExitPending
	default:
		return ExitDenied
	}
}

func ask(ctx context.Context, addr string, req wire.Request, wait time.Duration, stderr io.Writer) (
	wire.RequestStatus, error,
) {
	c, err := client.New(addr)
	if err != nil {
		return wire.RequestStatus{}, fmt.Errorf("request: %w", err)
	}

	st, err := c.Request(ctx, req)
	if err != nil {
		return wire.RequestStatus{}, fmt.Errorf("request: %w", err)
	}

	_, _ = fmt.Fprintf(stderr, "request %s sent; waiting up to %s for a decision\n", st.ID, wait)

	st, err = c.Await(ctx, st.ID, wait)
	if err != nil {
		return wire.RequestStatus{}, fmt.Errorf("request: %w", err)
	}

	return st, nil
}

func runGrants(ctx context.Context, args []string, std streams) error {
	fs := flags("grants", std.err)
	addr := relayFlag(fs)

	err := parse(fs, args)
	if err != nil {
		return err
	}

	c, err := client.New(*addr)
	if err != nil {
		return fmt.Errorf("grants: %w", err)
	}

	list, err := c.Grants(ctx)
	if err != nil {
		return fmt.Errorf("grants: %w", err)
	}

	tw := tabwriter.NewWriter(std.out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ENTRY\tEXPIRES\tAPPROVER")

	for _, g := range list.Grants {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", g.Entry, g.Expires.UTC().Format(time.RFC3339), g.Approver)
	}

	return flush(tw)
}

func flush(tw *tabwriter.Writer) error {
	err := tw.Flush()
	if err != nil {
		return fmt.Errorf("write: %w", err)
	}

	return nil
}

type adminFlags struct {
	socket  *string
	minutes *int
	message *string
}

const adminUsage = "usage: g0efilter-grants admin [-socket PATH] list | approve [-minutes N] ID | " +
	"deny [-message M] ID | revoke [-message M] ID"

func runAdmin(ctx context.Context, args []string, std streams) error {
	fs := flags("admin", std.err)
	f := adminFlags{
		socket:  fs.String("socket", env("GRANTS_ADMIN_SOCKET", defaultAdminSocket), "admin socket (GRANTS_ADMIN_SOCKET)"),
		minutes: fs.Int("minutes", 0, "approve: minutes to allow (default: as requested)"),
		message: fs.String("message", "", "deny or revoke: a note for the workload"),
	}

	err := parse(fs, args)
	if err != nil || fs.NArg() == 0 {
		_, _ = fmt.Fprintln(std.err, adminUsage)

		return errUsage
	}

	// Flags may also follow the action, as in "approve -minutes 5 ID".
	action := fs.Arg(0)

	err = parse(fs, fs.Args()[1:])
	if err != nil {
		return err
	}

	return f.do(ctx, action, fs.Args(), std)
}

func (f adminFlags) do(ctx context.Context, action string, rest []string, std streams) error {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer

		return d.DialContext(ctx, "unix", *f.socket)
	}}
	hc := &http.Client{Transport: transport, Timeout: adminTimeout}

	path := func(kind, verb string) string {
		return "/v1/admin/" + kind + "/" + url.PathEscape(rest[0]) + "/" + verb
	}

	switch {
	case action == "list" && len(rest) == 0:
		return adminList(ctx, hc, std.out)
	case action == "approve" && len(rest) == 1:
		return adminPost(ctx, hc, path("requests", "approve"), map[string]any{"minutes": *f.minutes}, std.out)
	case action == "deny" && len(rest) == 1:
		return adminPost(ctx, hc, path("requests", "deny"), map[string]any{"message": *f.message}, std.out)
	case action == "revoke" && len(rest) == 1:
		return adminPost(ctx, hc, path("grants", "revoke"), map[string]any{"message": *f.message}, std.out)
	default:
		_, _ = fmt.Fprintln(std.err, adminUsage)

		return errUsage
	}
}

func adminDo(ctx context.Context, hc *http.Client, method, path string, body any) ([]byte, error) {
	var reader io.Reader

	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode: %w", err)
		}

		reader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, "http://admin"+path, reader)
	if err != nil {
		return nil, fmt.Errorf("admin request: %w", err)
	}

	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("admin socket: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read admin answer: %w", err)
	}

	if resp.StatusCode >= http.StatusBadRequest {
		var e wire.Error
		if json.Unmarshal(data, &e) != nil || e.Error == "" {
			e.Error = resp.Status
		}

		return nil, &client.APIError{Code: resp.StatusCode, Message: e.Error}
	}

	return data, nil
}

func adminPost(ctx context.Context, hc *http.Client, path string, body any, stdout io.Writer) error {
	data, err := adminDo(ctx, hc, http.MethodPost, path, body)
	if err != nil {
		return err
	}

	_, err = stdout.Write(data)
	if err != nil {
		return fmt.Errorf("write: %w", err)
	}

	return nil
}

func adminList(ctx context.Context, hc *http.Client, stdout io.Writer) error {
	data, err := adminDo(ctx, hc, http.MethodGet, "/v1/admin/requests", nil)
	if err != nil {
		return err
	}

	var list struct {
		Requests []wire.RequestStatus `json:"requests"`
		Grants   []wire.Grant         `json:"grants"`
	}

	err = json.Unmarshal(data, &list)
	if err != nil {
		return fmt.Errorf("decode admin list: %w", err)
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "REQUEST\tSTATUS\tWORKLOAD\tDESTINATION\tMINUTES\tREASON")

	for _, r := range list.Requests {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s/%s:%d\t%d\t%s\n",
			r.ID, r.Status, r.Workload, r.Protocol, r.Host, r.Port, r.Minutes, r.Reason)
	}

	_, _ = fmt.Fprintln(tw, "\nGRANT\tEXPIRES\tDESTINATION\tAPPROVER")

	for _, g := range list.Grants {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s/%s:%d\t%s\n",
			g.ID, g.Expires.UTC().Format(time.RFC3339), g.Protocol, g.Host, g.Port, g.Approver)
	}

	return flush(tw)
}
