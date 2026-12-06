# Merges govulncheck's OpenVEX documents, one per Go module an image ships on each
# platform, into the image's document (jq -s, --arg digest, --args REPOSITORY...). A
# vulnerability is not_affected only if every document that has it says so, giving the
# weakest justification any does: one binary on one platform that can reach it makes
# the image affected.
def rank:
  if .status != "not_affected" then 0
  elif .justification == "vulnerable_code_not_present" then 2
  else 1
  end;

# A statement only applies to a subcomponent a scanner names exactly as written.
# govulncheck path-escapes module paths (golang.org%2Fx%2Fnet), which neither Grype nor
# Trivy matches, and Grype writes Go's own version without the v (stdlib@1.27.1), so
# each subcomponent is listed in every form.
def forms:
  .["@id"] as $id
  | ($id | gsub("%2[Ff]"; "/")) as $plain
  | [$id, $plain] + (if $plain | test("^pkg:golang/stdlib@v") then [$plain | sub("@v"; "@")] else [] end)
  | unique[]
  | {"@id": .};

($digest | sub(":"; "%3A")) as $version
| .[0] + {
    author: "g0lab",
    statements: [
      [.[].statements // [] | .[]]
      | group_by(.vulnerability["@id"])[]
      | ([.[].products[]?.subcomponents // [] | .[] | forms] | unique_by(.["@id"])) as $subcomponents
      | min_by(rank)
      | .products = [$ARGS.positional[] | {
          "@id": "pkg:oci/\(split("/") | last)@\($version)?repository_url=\(.)",
          subcomponents: $subcomponents
        }]
    ]
  }
