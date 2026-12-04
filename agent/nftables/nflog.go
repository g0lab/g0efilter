package nftables

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// NFLOG over nfnetlink, from include/uapi/linux/netfilter/nfnetlink_log.h.
const (
	nfnlSubsysULOG  = 4
	nfulnlMsgPacket = 0
	nfulnlMsgConfig = 1

	nfulaPayload = 9
	nfulaPrefix  = 10

	nfulaCfgCmd     = 1
	nfulaCfgMode    = 2
	nfulaCfgQThresh = 5

	nfulnlCfgCmdBind     = 1
	nfulnlCfgCmdPfBind   = 3
	nfulnlCfgCmdPfUnbind = 4

	nfulnlCopyPacket = 2

	// nfgenmsgLen is struct nfgenmsg: family, version and a big-endian group.
	nfgenmsgLen = 4
)

var errShortNflogMessage = errors.New("nflog message shorter than its nfgenmsg header")

// nflogPacket is what the agent reads from a logged packet: the rule's prefix and
// the packet's first copy-range bytes.
type nflogPacket struct {
	prefix  string
	payload []byte
}

// nflogReceiver is the part of a netlink socket the receive loop reads from.
type nflogReceiver interface {
	Receive() ([]netlink.Message, error)
}

type nflogConfig struct {
	group uint16
	attrs []netlink.Attribute
}

// runNflog binds group on a new socket and hands each logged packet to hook until
// ctx ends.
func runNflog(
	ctx context.Context, lg *slog.Logger, hook func(nflogPacket), group uint16, copyRange, qthresh uint32,
) error {
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return fmt.Errorf("nflog open failed: %w", err)
	}

	// Closing the socket also makes the kernel drop the group's binding, so a retry can bind it again.
	defer func() { _ = conn.Close() }()

	err = bindNflog(conn, group, copyRange, qthresh)
	if err != nil {
		return fmt.Errorf("register failed: %w", err)
	}

	// A deadline in the past wakes a blocked Receive once ctx ends.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()

	return receiveNflog(ctx, conn, lg, hook)
}

// bindNflog binds group to conn, copying up to copyRange bytes of each packet and
// batching up to qthresh packets per read.
func bindNflog(conn *netlink.Conn, group uint16, copyRange, qthresh uint32) error {
	// struct nfulnl_msg_config_mode: copy_range, copy_mode, padding.
	mode := append(binary.BigEndian.AppendUint32(nil, copyRange), nfulnlCopyPacket, 0)

	steps := []nflogConfig{
		// Legacy family binding, kept so the namespace's default logger is as before; nft's
		// log statements name their group and do not use it.
		{group: 0, attrs: []netlink.Attribute{{Type: nfulaCfgCmd, Data: []byte{nfulnlCfgCmdPfUnbind}}}},
		{group: 0, attrs: []netlink.Attribute{{Type: nfulaCfgCmd, Data: []byte{nfulnlCfgCmdPfBind}}}},
		// One message, so no packet can arrive ahead of the acknowledgment that ends the bind.
		{group: group, attrs: []netlink.Attribute{
			{Type: nfulaCfgCmd, Data: []byte{nfulnlCfgCmdBind}},
			{Type: nfulaCfgMode, Data: mode},
			{Type: nfulaCfgQThresh, Data: binary.BigEndian.AppendUint32(nil, qthresh)},
		}},
	}

	for _, step := range steps {
		attrs, err := netlink.MarshalAttributes(step.attrs)
		if err != nil {
			return fmt.Errorf("encode nflog config: %w", err)
		}

		header := []byte{unix.AF_UNSPEC, unix.NFNETLINK_V0, 0, 0}
		binary.BigEndian.PutUint16(header[2:], step.group)

		_, err = conn.Execute(netlink.Message{
			Header: netlink.Header{
				Type:  netlink.HeaderType(nfnlSubsysULOG<<8 | nfulnlMsgConfig),
				Flags: netlink.Request | netlink.Acknowledge,
			},
			Data: append(header, attrs...),
		})
		if err != nil {
			return fmt.Errorf("configure nflog group %d: %w", step.group, err)
		}
	}

	return nil
}

// receiveNflog hands each logged packet to hook until ctx ends, returning an
// error only when the socket fails for good.
func receiveNflog(ctx context.Context, conn nflogReceiver, lg *slog.Logger, hook func(nflogPacket)) error {
	for ctx.Err() == nil {
		msgs, err := conn.Receive()

		switch {
		case err == nil:
			dispatchNflog(lg, msgs, hook)
		case ctx.Err() != nil:
			// Cancellation woke the read; the loop condition ends the stream.
		case errors.Is(err, unix.ENOBUFS):
			// The kernel's queue to this socket overflowed; packets after the gap still arrive.
			lg.Warn("nflog.dropped", "reason", "the kernel dropped log messages the agent read too slowly")
		default:
			return fmt.Errorf("nflog receive failed: %w", err)
		}
	}

	return nil
}

func dispatchNflog(lg *slog.Logger, msgs []netlink.Message, hook func(nflogPacket)) {
	packetType := netlink.HeaderType(nfnlSubsysULOG<<8 | nfulnlMsgPacket)

	for _, msg := range msgs {
		if msg.Header.Type != packetType {
			continue
		}

		pkt, err := parseNflogPacket(msg.Data)
		if err != nil {
			lg.Debug("nflog.malformed", "error", err)

			continue
		}

		hook(pkt)
	}
}

// parseNflogPacket reads an NFULNL_MSG_PACKET body: an nfgenmsg header, then
// attributes, of which the agent needs only the prefix and the payload.
func parseNflogPacket(data []byte) (nflogPacket, error) {
	if len(data) < nfgenmsgLen {
		return nflogPacket{}, errShortNflogMessage
	}

	ad, err := netlink.NewAttributeDecoder(data[nfgenmsgLen:])
	if err != nil {
		return nflogPacket{}, fmt.Errorf("decode nflog attributes: %w", err)
	}

	var pkt nflogPacket

	for ad.Next() {
		switch ad.Type() {
		case nfulaPayload:
			pkt.payload = ad.Bytes()
		case nfulaPrefix:
			pkt.prefix = ad.String()
		}
	}

	err = ad.Err()
	if err != nil {
		return nflogPacket{}, fmt.Errorf("decode nflog attributes: %w", err)
	}

	return pkt, nil
}
