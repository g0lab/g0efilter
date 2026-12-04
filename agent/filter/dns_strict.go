package filter

import (
	"encoding/binary"
	"math"
	"net/netip"
	"time"
)

// A CNAME chain longer than this is not followed: resolvers give up long before.
const dnsMaxCNAMEHops = 16

// refusedIP is an answer address dns-strict will not open, and why.
type refusedIP struct {
	ip     string
	reason string
}

// SECURITY: strictAnswerIPs is what dns-strict opens from a reply, with its minimum
// TTL. Only a NOERROR reply to an A or AAAA query counts, and in it only IN records
// of the queried type owned by the query name or a name on its CNAME chain,
// followed through the answer section for at most 16 hops; whatever else a resolver
// adds is ignored. A special-purpose address is refused unless the IP allowlist
// covers it, so an allowed name cannot open the host, its link or cloud metadata.
func strictAnswerIPs(q *dnsQuery, resp *dnsReply, allow *ipAllowlist) ([]string, uint32, []refusedIP) {
	var (
		ips     []string
		refused []refusedIP
		minTTL  uint32
	)

	for _, record := range ownAnswers(q, resp) {
		rr := record.rr

		if reason := specialPurpose(record.ip); reason != "" && !allow.contains(record.ip) {
			refused = append(refused, refusedIP{ip: record.ip.String(), reason: reason})

			continue
		}

		if len(ips) == 0 || rr.ttl < minTTL {
			minTTL = rr.ttl
		}

		ips = append(ips, record.ip.String())
	}

	return ips, minTTL, refused
}

// ownAnswers are the reply's address answers of the queried type and class IN
// owned by the query name or a name on its CNAME chain.
func ownAnswers(q *dnsQuery, resp *dnsReply) []answerRecord {
	if q.question == nil || resp.rcode != rcodeSuccess ||
		(q.question.qtype != typeA && q.question.qtype != typeAAAA) {
		return nil
	}

	chain := cnameChain(q.question.wire, resp.records)
	own := make([]answerRecord, 0, len(resp.records))

	for _, record := range resp.records {
		rr := record.rr
		if record.ip != nil && rr.rtype == q.question.qtype && rr.class == classINET && onChain(rr.name, chain) {
			own = append(own, record)
		}
	}

	return own
}

// cnameChain is the query name and each IN CNAME target reached from it.
func cnameChain(name []byte, records []answerRecord) [][]byte {
	chain := [][]byte{name}

	for range dnsMaxCNAMEHops {
		next := cnameTarget(chain[len(chain)-1], records)
		if next == nil || onChain(next, chain) {
			break
		}

		chain = append(chain, next)
	}

	return chain
}

func cnameTarget(owner []byte, records []answerRecord) []byte {
	for _, record := range records {
		rr := record.rr
		if rr.rtype == typeCNAME && rr.class == classINET && equalFoldName(rr.name, owner) {
			return rr.rdata
		}
	}

	return nil
}

func onChain(name []byte, chain [][]byte) bool {
	for _, link := range chain {
		if equalFoldName(name, link) {
			return true
		}
	}

	return false
}

// SECURITY: specialPurpose names why an address reaches no remote service: the host
// itself (loopback, unspecified, 0.0.0.0/8), its link (link-local, where cloud
// metadata answers) or many hosts at once (multicast, limited broadcast). IPv4-mapped
// forms count as the IPv4 address they reach. Private and shared ranges are real
// service addresses and stay open.
func specialPurpose(ip []byte) string {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return ""
	}

	addr = addr.Unmap()

	switch {
	case addr.IsLoopback():
		return "loopback"
	case addr.IsUnspecified():
		return "unspecified"
	case addr.IsLinkLocalUnicast():
		return "link-local"
	case addr.IsMulticast():
		return "multicast"
	case addr.Is4() && addr.As4()[0] == 0:
		return "this-network"
	case addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return "broadcast"
	default:
		return ""
	}
}

// grantedTTL caps the TTL a client may cache an answer for when only grants open
// it: once they lapse its addresses close, so the client must ask again by then.
func grantedTTL(openings []opening, now time.Time) (uint32, bool) {
	var last time.Time

	for _, o := range openings {
		if o.until.IsZero() {
			return 0, false
		}

		if o.until.After(last) {
			last = o.until
		}
	}

	if last.IsZero() {
		return 0, false
	}

	return uint32(min(max(last.Sub(now)/time.Second, 0), math.MaxUint32)), true
}

// withAnswerTTLsCapped returns resp with every answer record's TTL at most limit,
// in a copy of its message, which parseReply has already checked.
func (r *dnsReply) withAnswerTTLsCapped(limit uint32) *dnsReply {
	capped := *r
	capped.msg = append([]byte(nil), r.msg...)
	msg := capped.msg
	off := dnsHeaderLen

	for range be16(msg, 4) {
		_, next, err := skipName(msg, off)
		if err != nil || next+4 > len(msg) {
			return r
		}

		off = next + 4
	}

	for range be16(msg, 6) {
		_, next, err := skipName(msg, off)
		if err != nil || next+10 > len(msg) {
			return r
		}

		if binary.BigEndian.Uint32(msg[next+4:]) > limit {
			binary.BigEndian.PutUint32(msg[next+4:], limit)
		}

		off = next + 10 + int(be16(msg, next+8))
	}

	return &capped
}
