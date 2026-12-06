package nftables

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/g0lab/g0efilter/agent/actions"
	"github.com/g0lab/g0efilter/agent/policy"
	nft "github.com/google/nftables"
	"golang.org/x/sys/unix"
)

// interval is an inclusive address range a set admits.
type interval struct{ first, last netip.Addr }

// portKey groups concatenated elements by their protocol and port.
type portKey struct {
	proto byte
	port  uint16
}

// coverage is what one family's sets admit: plain addresses, and addresses per port.
type coverage struct {
	addrs []interval
	ports map[portKey][]interval
}

// lastAddress is the top of a prefix, worked out on integers rather than the byte
// loop addrRange uses, so the two never share a mistake.
func lastAddress(first netip.Addr, bits int) netip.Addr {
	if first.Is4() {
		raw := first.As4()
		host := uint32(1)<<(32-bits) - 1

		return netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, binary.BigEndian.Uint32(raw[:])|host)))
	}

	raw := first.As16()
	hi, lo := binary.BigEndian.Uint64(raw[:8]), binary.BigEndian.Uint64(raw[8:])

	switch {
	case bits <= 64:
		hi |= ^uint64(0) >> bits
		lo = ^uint64(0)
	default:
		lo |= ^uint64(0) >> (bits - 64)
	}

	return netip.AddrFrom16([16]byte(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, hi), lo)))
}

// referenceInterval reads an entry with net/netip alone. An IPv4-mapped address or
// prefix names the IPv4 addresses it maps, as the userspace allowlist reads it.
func referenceInterval(addr string) (interval, bool) {
	if !strings.Contains(addr, "/") {
		a, err := netip.ParseAddr(addr)
		if err != nil {
			return interval{}, false
		}

		return interval{a.Unmap(), a.Unmap()}, true
	}

	p, err := netip.ParsePrefix(addr)
	if err != nil {
		return interval{}, false
	}

	p = p.Masked()
	first, bits := p.Addr(), p.Bits()

	if first.Is4In6() && bits >= 96 {
		first, bits = first.Unmap(), bits-96
	}

	return interval{first, lastAddress(first, bits)}, true
}

// normalize sorts and joins overlapping or adjacent intervals, so two descriptions
// of the same address set compare equal.
func normalize(in []interval) []interval {
	sorted := slices.Clone(in)
	slices.SortFunc(sorted, func(a, b interval) int { return a.first.Compare(b.first) })

	var out []interval

	for _, iv := range sorted {
		if n := len(out) - 1; n >= 0 {
			next := out[n].last.Next()
			if !next.IsValid() || next.BitLen() != iv.first.BitLen() || iv.first.Compare(next) <= 0 {
				if iv.last.Compare(out[n].last) > 0 {
					out[n].last = iv.last
				}

				continue
			}
		}

		out = append(out, iv)
	}

	return out
}

// fuzzRules is what the policy loader would accept from the fuzzed lists.
func fuzzRules(allow, deny string, mode uint8) PolicyRules {
	modes := []string{actions.ModeHTTPS, actions.ModeDNSStrict, actions.ModeDNS, actions.ModeHTTPS}
	rules := PolicyRules{Mode: modes[int(mode)%len(modes)], DefaultAllow: int(mode)%len(modes) == len(modes)-1}

	for entry := range strings.SplitSeq(allow, "\n") {
		_, err := policy.ParseIPPortRule(entry)
		if err == nil {
			rules.AllowIPs = append(rules.AllowIPs, strings.TrimSpace(entry))
		}
	}

	for entry := range strings.SplitSeq(deny, "\n") {
		rule, err := policy.ParseIPPortRule(entry)
		if err == nil && !rule.Constrained() {
			rules.DenyIPs = append(rules.DenyIPs, strings.TrimSpace(entry))
		}
	}

	if len(rules.AllowIPs) == 0 {
		rules.AllowIPs = []string{loopbackIPv4}
	}

	return rules
}

// expectedSets is what each named set should admit, worked out from the entries.
func expectedSets(t *testing.T, rules PolicyRules) map[string]coverage {
	t.Helper()

	want := map[string]coverage{}
	add := func(set string, iv interval, key *portKey) {
		c := want[set]
		if key == nil {
			c.addrs = append(c.addrs, iv)
		} else {
			if c.ports == nil {
				c.ports = map[portKey][]interval{}
			}

			c.ports[*key] = append(c.ports[*key], iv)
		}

		want[set] = c
	}

	family := func(iv interval) string { return map[bool]string{true: "v4", false: "v6"}[iv.first.Is4()] }

	for _, entry := range rules.AllowIPs {
		rule, _ := policy.ParseIPPortRule(entry)

		iv, ok := referenceInterval(rule.Addr)
		if !ok {
			t.Fatalf("the loader accepted %q, which net/netip cannot read", entry)
		}

		if !rule.Constrained() {
			add("allow_daddr_"+family(iv), iv, nil)

			continue
		}

		protos := map[string]byte{policy.ProtoTCP: unix.IPPROTO_TCP, policy.ProtoUDP: unix.IPPROTO_UDP}
		key := portKey{proto: protos[rule.Proto], port: uint16(rule.Port)} //nolint:gosec // ParseIPPortRule bounds it
		add("allow_daddr_port_"+family(iv), iv, &key)
	}

	// The generator keeps an empty allow set non-empty with a loopback placeholder.
	for set, placeholder := range map[string]string{"allow_daddr_v4": "127.0.0.1", "allow_daddr_v6": "::1"} {
		if len(want[set].addrs) == 0 {
			iv, _ := referenceInterval(placeholder)
			add(set, iv, nil)
		}
	}

	for _, entry := range rules.DenyIPs {
		iv, ok := referenceInterval(entry)
		if !ok {
			t.Fatalf("the loader accepted deny entry %q, which net/netip cannot read", entry)
		}

		add("deny_daddr_"+family(iv), iv, nil)
	}

	return want
}

// compiledSets compiles the ruleset with the agent's own parser and returns what
// every set it declares would hold, keyed by table and set name.
func compiledSets(t *testing.T, ruleset string) map[string]map[string]coverage {
	t.Helper()

	conn, err := nft.New()
	if err != nil {
		t.Fatalf("nft.New: %v", err)
	}

	err = compileRuleset(conn, ruleset)
	if err != nil {
		t.Fatalf("a ruleset from entries the loader accepted does not compile: %v", err)
	}

	tables := map[string]map[string]coverage{}

	for p := (&parser{lines: rulesetLines(ruleset)}); p.pos < len(p.lines); p.pos++ {
		args, ok := exactly(strings.Fields(p.lines[p.pos]), kwTable, "$", "$", "{")
		if !ok {
			continue
		}

		block, err := p.table(args[0], args[1])
		if err != nil {
			t.Fatalf("table %v: %v", args, err)
		}

		sets := map[string]coverage{}

		for _, decl := range block.sets {
			set, elements, err := decl.build(block.table)
			if err != nil {
				t.Fatalf("set %s: %v", decl.name, err)
			}

			sets[decl.name] = decodeSet(t, set, elements)
		}

		tables[args[0]+" "+args[1]] = sets
	}

	return tables
}

// decodeSet reads elements back as the kernel would, refusing any it would reject.
func decodeSet(t *testing.T, set *nft.Set, elements []nft.SetElement) coverage {
	t.Helper()

	got := coverage{ports: map[portKey][]interval{}}

	for i := 0; i < len(elements); i++ {
		e := elements[i]
		if len(e.Key) != int(set.KeyType.Bytes) || (set.Concatenation && len(e.KeyEnd) != len(e.Key)) {
			t.Fatalf("set %s (%s, %d-byte keys) holds a %d-byte element %x: the kernel refuses the whole ruleset",
				set.Name, set.KeyType.Name, set.KeyType.Bytes, len(e.Key), e.Key)
		}

		if set.Concatenation {
			key, iv := decodeConcat(t, set.Name, e)
			got.ports[key] = append(got.ports[key], iv)

			continue
		}

		var iv interval

		iv, i = decodeInterval(t, set.Name, elements, i)
		got.addrs = append(got.addrs, iv)
	}

	assertDisjoint(t, set.Name, got.addrs)

	for _, ivs := range got.ports {
		assertDisjoint(t, set.Name, ivs)
	}

	return got
}

// decodeInterval reads the start at i and its exclusive end, if one follows, and
// returns the index of the last element it read.
func decodeInterval(t *testing.T, name string, elements []nft.SetElement, i int) (interval, int) {
	t.Helper()

	if elements[i].IntervalEnd {
		t.Fatalf("set %s: an interval end %x with no start", name, elements[i].Key)
	}

	first, _ := netip.AddrFromSlice(elements[i].Key)
	last := lastAddress(first, 0)

	if i+1 < len(elements) && elements[i+1].IntervalEnd {
		end, _ := netip.AddrFromSlice(elements[i+1].Key)
		last = end.Prev()
		i++
	}

	if last.Compare(first) < 0 {
		t.Fatalf("set %s: an empty interval %s-%s", name, first, last)
	}

	return interval{first, last}, i
}

func decodeConcat(t *testing.T, name string, e nft.SetElement) (portKey, interval) {
	t.Helper()

	addrLen := len(e.Key) - 8
	tail, endTail := e.Key[addrLen:], e.KeyEnd[addrLen:]

	if !slices.Equal(tail, endTail) || !slices.Equal(tail[1:4], []byte{0, 0, 0}) || !slices.Equal(tail[6:], []byte{0, 0}) {
		t.Fatalf("set %s: element %x-%x is not one protocol and port", name, e.Key, e.KeyEnd)
	}

	first, _ := netip.AddrFromSlice(e.Key[:addrLen])
	last, _ := netip.AddrFromSlice(e.KeyEnd[:addrLen])

	if last.Compare(first) < 0 {
		t.Fatalf("set %s: an empty range %s-%s", name, first, last)
	}

	return portKey{proto: tail[0], port: binary.BigEndian.Uint16(tail[4:6])}, interval{first, last}
}

// assertDisjoint refuses overlapping intervals, which the kernel rejects.
func assertDisjoint(t *testing.T, name string, ivs []interval) {
	t.Helper()

	sorted := slices.SortedFunc(slices.Values(ivs), func(a, b interval) int { return a.first.Compare(b.first) })

	for i := 1; i < len(sorted); i++ {
		if sorted[i].first.Compare(sorted[i-1].last) <= 0 {
			t.Fatalf("set %s: %v overlaps %v, which the kernel refuses", name, sorted[i], sorted[i-1])
		}
	}
}

func sameCoverage(a, b []interval) bool {
	return slices.Equal(normalize(a), normalize(b))
}

// What the kernel enforces is what this compiler queues, so every set built from a
// policy must admit exactly the addresses its entries name: never more, never fewer.
func FuzzCompiledSetsAdmitExactlyThePolicysAddresses(f *testing.F) {
	for _, seed := range []struct {
		allow, deny string
		mode        uint8
	}{
		{"1.1.1.1\n10.0.0.0/8\n2001:db8::/32", "", 0},
		{"10.0.0.0/25\n10.0.0.128/25\n10.0.1.0\n10.0.1.1\n128.0.0.0/1", "", 0},
		{"fd00::/9\nfd80::/9\n::/1\nff00::/8", "", 1},
		{"0.0.0.0/0\n::/0", "", 0},
		{"255.255.255.255\nffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "", 0},
		{"10.0.0.0/8\n10.1.0.0/16\n10.1.2.3", "", 2},
		{"tcp/192.0.2.0/25:443\ntcp/192.0.2.128/25:443\nudp/192.0.2.1:53", "", 0},
		{"tcp/[2001:db8::1]:22\ntcp/2001:db8::/120:22\n1.2.3.4", "", 1},
		{"tcp/9.9.9.9:853\n9.9.9.9", "", 3},
		{"1.2.3.4", "6.6.6.6\n6.6.0.0/16\n2001:db8::6", 3},
		{"10.0.0.1/8", "", 0},
		{"::ffff:1.2.3.4\n::ffff:1.2.3.0/120", "::ffff:6.6.6.6", 3},
		{"tcp/[::ffff:1.2.3.4]:443", "", 0},
		{"", "", 0},
	} {
		f.Add(seed.allow, seed.deny, seed.mode)
	}

	f.Fuzz(func(t *testing.T, allow, deny string, mode uint8) {
		rules := fuzzRules(allow, deny, mode)

		v4, v6, portV4, portV6, err := classifyAllow(rules, rules.Mode)
		if err != nil {
			return // a constraint the mode cannot enforce is refused whole
		}

		denyV4, denyV6 := splitByFamily(rules.DenyIPs)

		ruleset := atomicReplacePreamble + GenerateRuleset(RulesetConfig{
			AllowV4: v4, AllowV6: v6, AllowPortV4: portV4, AllowPortV6: portV6, DenyV4: denyV4, DenyV6: denyV6,
			HTTPSPort: 65443, HTTPPort: 65080, DNSPort: 65053, Mode: rules.Mode, DefaultAllow: rules.DefaultAllow,
		})

		want := expectedSets(t, rules)

		for table, sets := range compiledSets(t, ruleset) {
			for name, got := range sets {
				if !sameCoverage(got.addrs, want[name].addrs) {
					t.Fatalf("%s set %s admits %v, the entries name %v\nallow %q deny %q",
						table, name, normalize(got.addrs), normalize(want[name].addrs), rules.AllowIPs, rules.DenyIPs)
				}

				for _, key := range slices.Collect(keys(got.ports, want[name].ports)) {
					if !sameCoverage(got.ports[key], want[name].ports[key]) {
						t.Fatalf("%s set %s admits %v on %+v, the entries name %v\nallow %q",
							table, name, normalize(got.ports[key]), key, normalize(want[name].ports[key]), rules.AllowIPs)
					}
				}
			}
		}
	})
}

// keys yields every port key either side names.
func keys(a, b map[portKey][]interval) func(func(portKey) bool) {
	return func(yield func(portKey) bool) {
		for k := range a {
			if !yield(k) {
				return
			}
		}

		for k := range b {
			if _, seen := a[k]; !seen && !yield(k) {
				return
			}
		}
	}
}
