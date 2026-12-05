# Functions for image-scan.sh (jq -L .github/scripts 'include "image-scan"; ...').
# Scanner output is untrusted and these strings reach Markdown and badges, so each
# finding keeps only fields of a known shape: an ID, package or version that is not
# plain ASCII from a short list of characters becomes "?".

def severities: ["critical", "high", "medium", "low", "unknown"];

def severity:
  (. // "" | tostring | ascii_downcase) as $s
  | if $s == "negligible" then "low"
    elif any(severities[]; . == $s) then $s
    else "unknown" end;

def rank: . as $s | severities | index($s);

def clean:
  (. // "" | tostring) as $v
  | if $v == "" then ""
    elif $v | test("^[A-Za-z0-9][A-Za-z0-9._+~:/@-]{0,127}$") then $v
    else "?" end;

# A $name parameter is also a filter called name, so these avoid the functions' names.
# Grype gives Go's version as go1.27.1 and Trivy as v1.27.1, so both become 1.27.1.
def finding($vid; $rating; $pkg; $installed; $fixes):
  {
    id: ($vid | clean),
    severity: ($rating | severity),
    package: ($pkg | clean),
    installed: (if $pkg == "stdlib" then $installed // "" | tostring | sub("^(go|v)"; "") else $installed end
      | clean),
    fixed: ([$fixes[] | clean | select(. != "")] | unique)
  };

def cve($related): if startswith("CVE-") then . else ([$related[] | select(startswith("CVE-"))][0] // .) end;

# Grype names a Go finding by its GO- ID, Trivy by its CVE, so Grype's takes the CVE
# from relatedVulnerabilities. Grype lists what a VEX document suppressed under ignoredMatches.
def grype:
  {
    findings: [.matches[]? | [.relatedVulnerabilities[]?.id | strings] as $related
      | finding(.vulnerability.id // "" | tostring | cve($related); .vulnerability.severity;
        .artifact.name; .artifact.version; [.vulnerability.fix.versions[]?])],
    suppressed: ([.ignoredMatches[]?] | length)
  };

# Trivy lists what a VEX document suppressed under ExperimentalModifiedFindings, given
# --show-suppressed.
def trivy:
  {
    findings: [.Results[]? | .Vulnerabilities[]? | finding(.VulnerabilityID; .Severity;
      .PkgName; .InstalledVersion; [.FixedVersion // "" | tostring | splits(", *")])],
    suppressed: ([.Results[]? | .ExperimentalModifiedFindings[]?] | length)
  };

def version: sub("@.*$"; "") | split(":") | if length > 1 then last else "" end | clean;

# summary: the release and each scanner's normalised results, from $files keyed by
# name: release.json and a SCANNER-IMAGE.json for each scan that finished.
def summary($files; $date; $grype_image; $trivy_image):
  $files["release.json"] as $release
  | {
      tag: ($release.tag | clean),
      date: ($date | clean),
      scanners: [{name: "grype", version: ($grype_image | version)}, {name: "trivy", version: ($trivy_image | version)}],
      images: [$release.images[] | .name as $name | {
        name: ($name | clean),
        ref: (.ref | clean),
        results: ({}
          + if $files["grype-\($name).json"] then {grype: ($files["grype-\($name).json"] | grype)} else {} end
          + if $files["trivy-\($name).json"] then {trivy: ($files["trivy-\($name).json"] | trivy)} else {} end)
      }]
    };

def counts:
  (reduce .[] as $f ({}; .[$f.severity] += 1)) as $c
  | reduce severities[] as $s ({}; .[$s] = ($c[$s] // 0));

# merged: an image's findings, one per vulnerability and package, with every scanner
# that found it and the highest severity any gave it.
def merged:
  [.results | to_entries[] | .key as $scanner | .value.findings[] | . + {scanner: $scanner}]
  | group_by([.id, .package, .installed])
  | map(.[0] + {
      severity: (map(.severity) | min_by(rank)),
      fixed: (map(.fixed[]) | unique),
      scanners: (map(.scanner) | unique)
    })
  | sort_by((.severity | rank), .id, .package);

def message:
  [severities[] as $s | .[$s] as $n | select($n > 0) | "\($n) \($s)"]
  | if length == 0 then "none" else join(", ") end;

def colour:
  if .critical > 0 then "red"
  elif .high > 0 then "orange"
  elif .medium > 0 then "yellow"
  elif .low > 0 or .unknown > 0 then "yellowgreen"
  else "brightgreen" end;

def component: if . == "g0efilter" then "agent" else ltrimstr("g0efilter-") end;

def badge($name):
  .images[] | select(.name == $name) | (merged | counts) as $counts
  | {schemaVersion: 1, label: "\($name | component) vulns", message: ($counts | message),
      color: ($counts | colour)};

def title: (.[0:1] | ascii_upcase) + .[1:];

def code: "`\(.)`";

def report($repository):
  . as $summary
  | ($summary.scanners | map({key: .name, value: .version}) | from_entries) as $versions
  | "https://github.com/\($repository)" as $url
  | [
      "# Image vulnerability scans",
      "",
      "g0efilter \($summary.tag), scanned \($summary.date) for linux/amd64 by "
        + ([$summary.scanners[] | "\(.name | title) \(.version)"] | join(" and "))
        + ", with each image's signed OpenVEX document applied. Every run is listed under"
        + " [Image Scan](\($url)/actions/workflows/image-scan.yaml); to repeat a scan, see"
        + " [Vulnerabilities and VEX](\($url)/blob/main/docs/verifying.md#vulnerabilities-and-vex).",
      ($summary.images[] | . as $image | (
        "",
        "## \($image.name)",
        "",
        "\($image.ref | code), the same digest on Docker Hub.",
        "",
        "| Scanner | Critical | High | Medium | Low | Unknown | Suppressed by VEX |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ($image.results | to_entries[] | (.value.findings | counts) as $c
          | "| \(.key | title) \($versions[.key]) | \($c.critical) | \($c.high) | \($c.medium)"
            + " | \($c.low) | \($c.unknown) | \(.value.suppressed) |"),
        "",
        ($image | merged) as $findings
        | if ($findings | length) == 0 then "No known vulnerabilities."
          else (
            "| Severity | Vulnerability | Package | Installed | Fixed in | Found by |",
            "| --- | --- | --- | --- | --- | --- |",
            ($findings[] | "| \(.severity) | \(.id | code) | \(.package | code) | \(.installed | code)"
              + " | \(if .fixed == [] then "" else .fixed | map(code) | join(", ") end)"
              + " | \(.scanners | map(title) | join(", ")) |")
          ) end
      ))
    ]
  | join("\n");

def criticals:
  .images[] as $image
  | $image | merged[] | select(.severity == "critical")
  | "\($image.name): \(.id) in \(.package) \(.installed), found by \(.scanners | map(title) | join(" and "))";
