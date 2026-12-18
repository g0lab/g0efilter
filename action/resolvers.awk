# resolv.conf less the nameservers g0efilter cannot forward to, the rest kept in order:
# a loopback stub's own forwards come back through the filter, and an unspecified or
# unparsed address reaches nothing. No {n} repeats: mawk 1.3.4 panics on one.
function usable(addr, mapped) {
  addr = tolower(addr)
  if (addr !~ /^[0-9a-f:.]+$/) return 0
  if (addr !~ /:/ && addr !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) return 0
  # IPv6 loopback or unspecified, however spelled: only zeros and colons, then at most a 1.
  if (addr ~ /^[0:]*:0*1?$/) return 0
  # An IPv4-mapped address is judged as its IPv4 address, written dotted or in hex.
  mapped = sub(/^[0:]*:ffff:/, "", addr)
  if (mapped && addr ~ /^(7f[0-9a-f][0-9a-f]:[0-9a-f]+|0+:0+)$/) return 0
  return addr !~ /^127\./ && addr !~ /^0+\.0+\.0+\.0+$/
}

$1 == "nameserver" && !usable($2) { next }
{ print }
