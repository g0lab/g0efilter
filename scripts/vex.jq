# Merges govulncheck's OpenVEX documents, one per Go module an image ships, into
# the image's document (jq -s, --arg digest, --args REPOSITORY...). A vulnerability
# is not_affected only if every module that has it says so, giving the weakest
# justification any does: one binary that can reach it makes the image affected.
def rank:
  if .status != "not_affected" then 0
  elif .justification == "vulnerable_code_not_present" then 2
  else 1
  end;

($digest | sub(":"; "%3A")) as $version
| .[0] + {
    author: "g0lab",
    statements: [
      [.[].statements // [] | .[]]
      | group_by(.vulnerability["@id"])[]
      | ([.[].products[]?.subcomponents // [] | .[]] | unique_by(.["@id"])) as $subcomponents
      | min_by(rank)
      | .products = [$ARGS.positional[] | {
          "@id": "pkg:oci/\(split("/") | last)@\($version)?repository_url=\(.)",
          subcomponents: $subcomponents
        }]
    ]
  }
