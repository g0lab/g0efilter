//nolint:paralleltest // every kernel test owns the namespace's whole ruleset
package nftables

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	guardTun  = "g0guard"
	guardPeer = "203.0.113.2"
	guardHost = "203.0.113.1"
	guardPort = 65053
	// guardSpare is a port no rule names, the control that direct delivery works.
	guardSpare = 65054
)

// tunPeer opens a TUN interface: a packet written to it arrives as if a peer on that
// link sent it, the path a direct, non-redirected sender takes.
func tunPeer(t *testing.T) *os.File {
	t.Helper()

	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("open /dev/net/tun: %v", err)
	}

	ifr, err := unix.NewIfreq(guardTun)
	if err != nil {
		t.Fatal(err)
	}

	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)

	err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr)
	if err != nil {
		_ = unix.Close(fd)

		t.Fatalf("create %s: %v", guardTun, err)
	}

	tun := os.NewFile(uintptr(fd), guardTun)

	t.Cleanup(func() { _ = tun.Close() })

	run(t, "", "sh", "-c", "ip link set "+guardTun+" up && ip addr add "+guardHost+"/24 dev "+guardTun+
		" && ip addr add 2001:db8:77::1/64 dev "+guardTun+" nodad")

	return tun
}

func onesSum(sum uint32, b []byte) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}

	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}

	return sum
}

func fold(sum uint32) uint16 {
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}

	return ^uint16(sum)
}

// ipPacket wraps a transport segment from src to dst, checksums filled in, as a
// peer's kernel would send it.
func ipPacket(src, dst netip.Addr, proto byte, segment []byte) []byte {
	offset := 6 // the UDP checksum
	if proto == unix.IPPROTO_TCP {
		offset = 16
	}

	pseudo := onesSum(onesSum(0, src.AsSlice()), dst.AsSlice()) + uint32(proto) +
		uint32(len(segment)) //nolint:gosec // a small test packet
	binary.BigEndian.PutUint16(segment[offset:], fold(onesSum(pseudo, segment)))

	if src.Is4() {
		packet := make([]byte, 20+len(segment))
		header := packet[:20]
		header[0], header[8], header[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(header[2:], uint16(20+len(segment))) //nolint:gosec // a small test packet
		copy(header[12:], src.AsSlice())
		copy(header[16:], dst.AsSlice())
		binary.BigEndian.PutUint16(header[10:], fold(onesSum(0, header)))
		copy(packet[20:], segment)

		return packet
	}

	packet := make([]byte, 40+len(segment))
	header := packet[:40]
	header[0], header[6], header[7] = 0x60, proto, 64
	binary.BigEndian.PutUint16(header[4:], uint16(len(segment))) //nolint:gosec // a small test packet
	copy(header[8:], src.AsSlice())
	copy(header[24:], dst.AsSlice())
	copy(packet[40:], segment)

	return packet
}

func udpSegment(sport, dport uint16, payload string) []byte {
	segment := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(segment[0:], sport)
	binary.BigEndian.PutUint16(segment[2:], dport)
	binary.BigEndian.PutUint16(segment[4:], uint16(8+len(payload))) //nolint:gosec // a small test packet

	return append(segment, payload...)
}

func synSegment(sport, dport uint16) []byte {
	segment := make([]byte, 20)
	binary.BigEndian.PutUint16(segment[0:], sport)
	binary.BigEndian.PutUint16(segment[2:], dport)
	binary.BigEndian.PutUint32(segment[4:], 1)
	segment[12], segment[13] = 5<<4, 0x02 // header length, SYN
	binary.BigEndian.PutUint16(segment[14:], 64240)

	return segment
}

// received reports whether listener reads payload within a short wait.
func received(t *testing.T, listener net.PacketConn, payload string) bool {
	t.Helper()

	_ = listener.SetReadDeadline(time.Now().Add(500 * time.Millisecond))

	buf := make([]byte, 512)

	for {
		n, _, err := listener.ReadFrom(buf)
		if err != nil {
			return false
		}

		if string(buf[:n]) == payload {
			return true
		}
	}
}

// synAcked reports whether the kernel answered a SYN from port with a SYN-ACK.
func synAcked(tun *os.File, port uint16) bool {
	_ = tun.SetReadDeadline(time.Now().Add(500 * time.Millisecond))

	buf := make([]byte, 1500)

	for {
		n, err := tun.Read(buf)
		if err != nil {
			return false
		}

		packet := buf[:n]
		if n < 40 || packet[0]>>4 != 4 || packet[9] != unix.IPPROTO_TCP {
			continue
		}

		segment := packet[int(packet[0]&0x0f)*4:]
		if binary.BigEndian.Uint16(segment[0:]) == port && segment[13]&0x12 == 0x12 {
			return true
		}
	}
}

func listenUDP(t *testing.T, port int) net.PacketConn {
	t.Helper()

	listener, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", ":"+strconv.Itoa(port))
	if err != nil {
		t.Fatalf("listen udp %d: %v", port, err)
	}

	t.Cleanup(func() { _ = listener.Close() })

	return listener
}

func writePacket(t *testing.T, tun *os.File, packet []byte) {
	t.Helper()

	_, err := tun.Write(packet)
	if err != nil && !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("write to %s: %v", guardTun, err)
	}
}

// A query redirected to the DNS proxy, by the output hook or a bridge's prerouting,
// reaches it over IPv4 and IPv6; one sent straight to its port from a peer is dropped.
func TestKernelTheDNSProxyAcceptsOnlyRedirectedOrLoopbackQueries(t *testing.T) {
	requireKernel(t)
	trafficNet(t)

	tun := tunPeer(t)
	applyForTest(t, RulesetConfig{
		AllowV4: []string{"192.0.2.10"}, HTTPSPort: 18443, HTTPPort: 18080, DNSPort: guardPort,
		Mode: "dns", BridgeInterfaces: []string{guardTun},
	})

	proxy := listenUDP(t, guardPort)
	spare := listenUDP(t, guardSpare)

	// A container queries a resolver beyond the bridge, which prerouting redirects;
	// the direct sender aims at the agent's own address on the bridge.
	for _, family := range []struct{ peer, host, resolver string }{
		{guardPeer, guardHost, "192.0.2.53"},
		{"2001:db8:77::2", "2001:db8:77::1", "2001:db8::53"},
	} {
		peer, host := netip.MustParseAddr(family.peer), netip.MustParseAddr(family.host)
		resolver := netip.MustParseAddr(family.resolver)

		writePacket(t, tun, ipPacket(peer, resolver, unix.IPPROTO_UDP, udpSegment(40000, 53, "redirected "+family.host)))

		if !received(t, proxy, "redirected "+family.host) {
			t.Errorf("%s: a bridged query redirected to the proxy did not arrive", family.host)
		}

		writePacket(t, tun, ipPacket(peer, host, unix.IPPROTO_UDP, udpSegment(40001, guardPort, "direct "+family.host)))

		if received(t, proxy, "direct "+family.host) {
			t.Errorf("%s: a query sent straight to the proxy port was accepted", family.host)
		}

		writePacket(t, tun, ipPacket(peer, host, unix.IPPROTO_UDP, udpSegment(40002, guardSpare, "spare "+family.host)))

		if !received(t, spare, "spare "+family.host) {
			t.Errorf("%s: direct delivery to an unguarded port failed, so the test proves nothing", family.host)
		}
	}

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "udp", "192.0.2.99:53")
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = conn.Close() }()

	_, _ = conn.Write([]byte("workload"))

	if !received(t, proxy, "workload") {
		t.Error("the workload's own query, redirected on output, did not reach the proxy")
	}
}

// The HTTPS proxy answers a bridged connection redirected from 443, and never a SYN
// sent straight to its port.
func TestKernelTheHTTPSProxyAcceptsOnlyRedirectedConnections(t *testing.T) {
	requireKernel(t)
	trafficNet(t)

	tun := tunPeer(t)
	applyForTest(t, RulesetConfig{
		AllowV4: []string{"192.0.2.10"}, HTTPSPort: 18443, HTTPPort: 18080, DNSPort: guardPort,
		Mode: "https", BridgeInterfaces: []string{guardTun},
	})

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", ":18443")
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = listener.Close() }()

	peer, host := netip.MustParseAddr(guardPeer), netip.MustParseAddr(guardHost)

	writePacket(t, tun, ipPacket(peer, netip.MustParseAddr("192.0.2.99"), unix.IPPROTO_TCP, synSegment(41000, 443)))

	if !synAcked(tun, 443) {
		t.Error("a bridged connection redirected from 443 was not answered")
	}

	writePacket(t, tun, ipPacket(peer, host, unix.IPPROTO_TCP, synSegment(41001, 18443)))

	if synAcked(tun, 18443) {
		t.Error("a SYN sent straight to the HTTPS proxy port was answered")
	}
}
