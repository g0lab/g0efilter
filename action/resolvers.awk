# resolv.conf less the nameservers g0efilter cannot forward to, the rest kept in order:
# a loopback stub's own forwards come back through the filter, and an unspecified or
# unparsed address reaches nothing.
function usable(addr) {
  addr = tolower(addr)
  if (addr !~ /^[0-9a-f:.]+$/) return 0
  if (addr ~ /^127\./ || addr ~ /^::ffff:127\./ || addr ~ /^(0+:){7}0*1$/) return 0
  return addr != "0.0.0.0" && addr != "::" && addr != "::1"
}

$1 == "nameserver" && !usable($2) { next }
{ print }
