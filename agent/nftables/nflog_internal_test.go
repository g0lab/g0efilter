package nftables

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"os"
	"slices"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func nflogMessage(tb testing.TB, attrs ...netlink.Attribute) []byte {
	tb.Helper()

	body, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		tb.Fatalf("marshal attributes: %v", err)
	}

	return append([]byte{unix.AF_INET, unix.NFNETLINK_V0, 0, 0}, body...)
}

// rawAttribute writes an attribute header as-is, so a test can lie about its length.
func rawAttribute(length, kind uint16, data ...byte) []byte {
	attr := binary.NativeEndian.AppendUint16(make([]byte, 0, 4+len(data)), length)
	attr = binary.NativeEndian.AppendUint16(attr, kind)

	return append(attr, data...)
}

func packetMessage(tb testing.TB, prefix string) netlink.Message {
	tb.Helper()

	return netlink.Message{
		Header: netlink.Header{Type: netlink.HeaderType(nfnlSubsysULOG<<8 | nfulnlMsgPacket)},
		Data: nflogMessage(tb,
			netlink.Attribute{Type: nfulaPrefix, Data: []byte(prefix + "\x00")},
			netlink.Attribute{Type: nfulaPayload, Data: ipv4Packet(protoTCP, 0, nil, ports(40000, 443))},
		),
	}
}

func TestAnNflogPacketYieldsItsPrefixAndPayload(t *testing.T) {
	t.Parallel()

	payload := ipv4Packet(protoUDP, 0, nil, ports(40000, 53))

	pkt, err := parseNflogPacket(nflogMessage(t,
		netlink.Attribute{Type: 1, Data: []byte{0x08, 0x00, 3, 0}},
		netlink.Attribute{Type: nfulaPrefix, Data: []byte("blocked\x00")},
		netlink.Attribute{Type: nfulaPayload, Data: payload},
		netlink.Attribute{Type: 99, Data: []byte{1, 2, 3}},
	))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	if pkt.prefix != "blocked" || !bytes.Equal(pkt.payload, payload) {
		t.Errorf("parsed prefix %q payload %x, want %q and %x", pkt.prefix, pkt.payload, "blocked", payload)
	}
}

func TestMalformedNflogMessagesAreRefused(t *testing.T) {
	t.Parallel()

	header := []byte{unix.AF_INET, unix.NFNETLINK_V0, 0, 0}
	good := nflogMessage(t, netlink.Attribute{Type: nfulaPrefix, Data: []byte("x\x00")})

	for name, data := range map[string][]byte{
		"empty":                               {},
		"shorter than nfgenmsg":               {unix.AF_INET, 0, 0},
		"attribute longer than the message":   slices.Concat(header, rawAttribute(255, nfulaPayload, 1, 2)),
		"attribute shorter than its header":   slices.Concat(header, rawAttribute(2, nfulaPrefix)),
		"attribute header cut off":            slices.Concat(header, []byte{8, 0, nfulaPayload}),
		"good attribute then a truncated one": slices.Concat(good, rawAttribute(64, nfulaPayload, 1)),
	} {
		_, err := parseNflogPacket(data)
		if err == nil {
			t.Errorf("%s: parsed without error", name)
		}
	}
}

type nflogRead struct {
	msgs []netlink.Message
	err  error
}

// fakeNflogSocket replays reads, then ends the stream the way a canceled context does.
type fakeNflogSocket struct {
	reads  []nflogRead
	cancel context.CancelFunc
}

func (f *fakeNflogSocket) Receive() ([]netlink.Message, error) {
	if len(f.reads) == 0 {
		f.cancel()

		return nil, &netlink.OpError{Op: "receive", Err: os.ErrDeadlineExceeded}
	}

	read := f.reads[0]
	f.reads = f.reads[1:]

	return read.msgs, read.err
}

func TestTheNflogStreamSurvivesAnOverrunAndSkipsWhatIsNotAPacket(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	notPacket := packetMessage(t, "config")
	notPacket.Header.Type = netlink.HeaderType(nfnlSubsysULOG<<8 | nfulnlMsgConfig)

	malformed := packetMessage(t, "malformed")
	malformed.Data = malformed.Data[:2]

	socket := &fakeNflogSocket{cancel: cancel, reads: []nflogRead{
		{msgs: []netlink.Message{packetMessage(t, "first"), notPacket, malformed}},
		{err: &netlink.OpError{Op: "receive", Err: os.NewSyscallError("recvmsg", unix.ENOBUFS)}},
		{msgs: []netlink.Message{packetMessage(t, "second")}},
	}}

	var (
		logs     bytes.Buffer
		prefixes []string
	)

	lg := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	err := receiveNflog(ctx, socket, lg, func(p nflogPacket) { prefixes = append(prefixes, p.prefix) })
	if err != nil {
		t.Fatalf("the stream ended with %v, want nil once the context ends", err)
	}

	if !slices.Equal(prefixes, []string{"first", "second"}) {
		t.Errorf("hook saw %q, want the two packets either side of the overrun", prefixes)
	}

	if !bytes.Contains(logs.Bytes(), []byte(`"msg":"nflog.dropped"`)) {
		t.Errorf("the overrun was not reported: %s", logs.String())
	}
}

func TestTheNflogStreamEndsWhenTheSocketFails(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	socket := &fakeNflogSocket{cancel: cancel, reads: []nflogRead{
		{err: &netlink.OpError{Op: "receive", Err: unix.EBADF}},
	}}

	err := receiveNflog(ctx, socket, slog.New(slog.DiscardHandler), func(nflogPacket) {})
	if !errors.Is(err, unix.EBADF) {
		t.Errorf("the stream ended with %v, want the socket's EBADF so the agent rebinds", err)
	}
}

func FuzzParseNflogPacket(f *testing.F) {
	f.Add(nflogMessage(f,
		netlink.Attribute{Type: nfulaPrefix, Data: []byte("blocked\x00")},
		netlink.Attribute{Type: nfulaPayload, Data: ipv4Packet(protoTCP, 0, nil, ports(40000, 443))},
	))
	f.Add([]byte{})
	f.Add([]byte{unix.AF_INET6, 0, 0, 0, 0xff, 0xff, nfulaPayload, 0})

	hook := createNflogHook(slog.New(slog.DiscardHandler))

	f.Fuzz(func(t *testing.T, data []byte) {
		pkt, err := parseNflogPacket(data)
		if err != nil {
			return
		}

		if len(pkt.payload) > len(data) || len(pkt.prefix) > len(data) {
			t.Fatalf("parsed %d payload and %d prefix bytes from %d", len(pkt.payload), len(pkt.prefix), len(data))
		}

		hook(pkt)
	})
}
