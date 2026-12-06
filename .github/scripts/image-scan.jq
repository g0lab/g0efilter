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

def scanners: ["grype", "trivy"];

def arch: sub("^linux/"; "");

# valid($scanner; $ref; $platform): whether a result is $scanner's own output for
# exactly $ref on $platform. An empty object, another tool's output or another image's
# must never count as a clean scan.
def valid($scanner; $ref; $platform):
  type == "object"
  and if $scanner == "grype" then
      (.matches | type == "array")
      and .descriptor.name == "grype"
      and .source.type == "image"
      and (.source.target.userInput | type == "string" and sub("^registry:"; "") == $ref)
      and .source.target.architecture == ($platform | arch)
    elif $scanner == "trivy" then
      .SchemaVersion == 2
      and .ArtifactType == "container_image"
      and .ArtifactName == $ref
      and (.Results // [] | type == "array")
      and .Metadata.ImageConfig.architecture == ($platform | arch)
    else false end;

def normalised($scanner): if $scanner == "grype" then grype else trivy end;

# summary: the release and each scan, from $files keyed by name: release.json and a
# SCANNER-IMAGE-ARCH.json for each scan that finished. A scan is ok, missing, or
# invalid when its file is not that scanner's result for that image and platform.
def summary($files; $date; $grype_image; $trivy_image; $platforms):
  $files["release.json"] as $release
  | {
      tag: ($release.tag | clean),
      date: ($date | clean),
      platforms: [$platforms[] | arch | clean],
      scanners: [{name: "grype", version: ($grype_image | version)}, {name: "trivy", version: ($trivy_image | version)}],
      images: [$release.images[] | .name as $name | .ref as $ref | {
        name: ($name | clean),
        ref: ($ref | clean),
        scans: [scanners[] as $scanner | $platforms[] as $platform
          | "\($scanner)-\($name)-\($platform | arch).json" as $file
          | {scanner: $scanner, platform: ($platform | arch | clean)}
            + if ($files | has($file) | not) then {status: "missing", findings: [], suppressed: 0}
              elif ($files[$file] | valid($scanner; $ref; $platform)) then
                {status: "ok"} + ($files[$file] | normalised($scanner))
              else {status: "invalid", findings: [], suppressed: 0} end]
      }]
    };

def counts:
  (reduce .[] as $f ({}; .[$f.severity] += 1)) as $c
  | reduce severities[] as $s ({}; .[$s] = ($c[$s] // 0));

# merged: an image's findings from every scan that finished, one per vulnerability
# and package, with each scanner and platform that found it and the highest severity
# any gave it.
def merged:
  [.scans[] | select(.status == "ok") | .scanner as $scanner | .platform as $platform
    | .findings[] | . + {scanner: $scanner, platform: $platform}]
  | group_by([.id, .package, .installed])
  | map(.[0] + {
      severity: (map(.severity) | min_by(rank)),
      fixed: (map(.fixed[]) | unique),
      scanners: (map(.scanner) | unique),
      platforms: (map(.platform) | unique)
    } | del(.scanner, .platform))
  | sort_by((.severity | rank), .id, .package);

def outcome: {missing: "did not finish", invalid: "gave no result for this image and platform"}[.];

# incomplete: each scan an image lacks, one line per scan.
def incomplete:
  .images[] as $image
  | $image.scans[] | select(.status != "ok") | "\($image.name): \(.scanner) \(.platform) \(.status | outcome)";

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

def badge_label($name; $platforms): "\($name | component) vulns (\($platforms | join(", ")))";

# dated: a badge's message with the day it was scanned, so one the workflow stopped
# updating shows its age.
def dated($date): "\(.) (\($date))";

# badge: an incomplete scan reads "incomplete" in grey, unless a scan that finished
# found a critical, which stays red.
def badge($name):
  .platforms as $platforms
  | .date as $date
  | .images[] | select(.name == $name) | (merged | counts) as $counts
  | ([.scans[] | select(.status != "ok")] | length > 0) as $incomplete
  | {
      schemaVersion: 1,
      label: badge_label($name; $platforms),
      message: ((if $incomplete | not then $counts | message
        elif ($counts | message) == "none" then "incomplete"
        else "incomplete: \($counts | message)" end) | dated($date)),
      color: (if $counts.critical > 0 then "red" elif $incomplete then "lightgrey" else $counts | colour end)
    };

# unverified_badge: no image was scanned, as the release's VEX documents did not verify.
def unverified_badge($name; $platforms; $date):
  {schemaVersion: 1, label: badge_label($name; [$platforms[] | arch]), message: ("unverified" | dated($date)),
    color: "lightgrey"};

def title: (.[0:1] | ascii_upcase) + .[1:];

def code: "`\(.)`";

def report($repository):
  . as $summary
  | ($summary.scanners | map({key: .name, value: .version}) | from_entries) as $versions
  | "https://github.com/\($repository)" as $url
  | [
      "# Image vulnerability scans",
      "",
      "g0efilter \($summary.tag), scanned \($summary.date) for "
        + ($summary.platforms | map("linux/\(.)") | join(" and ")) + " by "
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
        "| Scanner | Platform | Critical | High | Medium | Low | Unknown | Suppressed by VEX |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ($image.scans[] | (.findings | counts) as $c
          | "| \(.scanner | title) \($versions[.scanner]) | \(.platform) | "
            + if .status == "ok" then
                "\($c.critical) | \($c.high) | \($c.medium) | \($c.low) | \($c.unknown) | \(.suppressed) |"
              else "\(.status | outcome) | | | | | |" end),
        "",
        (if [$image.scans[] | select(.status != "ok")] == [] then empty
          else "Incomplete: a scan above gave no result, so this image may have findings not listed.", "" end),
        ($image | merged) as $findings
        | if ($findings | length) == 0 then "No known vulnerabilities in the scans that finished."
          else (
            "| Severity | Vulnerability | Package | Installed | Fixed in | Found by | Platforms |",
            "| --- | --- | --- | --- | --- | --- | --- |",
            ($findings[] | "| \(.severity) | \(.id | code) | \(.package | code) | \(.installed | code)"
              + " | \(if .fixed == [] then "" else .fixed | map(code) | join(", ") end)"
              + " | \(.scanners | map(title) | join(", ")) | \(.platforms | join(", ")) |")
          ) end
      ))
    ]
  | join("\n");

# unverified_report: the page when the latest release's VEX documents did not verify.
def unverified_report($repository; $date):
  [
    "# Image vulnerability scans",
    "",
    "The latest release's OpenVEX attestations could not be verified on \($date | clean), so no image"
      + " was scanned. See [Image Scan](https://github.com/\($repository)/actions/workflows/image-scan.yaml)."
  ]
  | join("\n");

def criticals:
  .images[] as $image
  | $image | merged[] | select(.severity == "critical")
  | "\($image.name): \(.id) in \(.package) \(.installed) on \(.platforms | join(" and ")),"
    + " found by \(.scanners | map(title) | join(" and "))";
