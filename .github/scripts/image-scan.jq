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

# path: a file in the image, as Grype writes it (/app/g0efilter); Trivy drops the slash.
def path: (. // "" | tostring | ltrimstr("/")) as $p | if $p == "" then empty else "/" + ($p | clean) end;

# kind: one name for a package type, which Grype and Trivy each name their own way.
def kind:
  (. // "" | tostring) as $t
  | {"go-module": "go", "gobinary": "go", "deb": "deb", "debian": "deb", "apk": "apk", "alpine": "apk"}[$t]
    // ($t | clean);

# A $name parameter is also a filter called name, so these avoid the functions' names.
# Grype gives Go's version as go1.27.1 and Trivy as v1.27.1, so both become 1.27.1.
def finding($vid; $rating; $pkg; $installed; $fixes; $where; $ptype):
  {
    id: ($vid | clean),
    severity: ($rating | severity),
    package: ($pkg | clean),
    installed: (if $pkg == "stdlib" then $installed // "" | tostring | sub("^(go|v)"; "") else $installed end
      | clean),
    fixed: ([$fixes[] | clean | select(. != "")] | unique),
    where: ([$where[] | path] | unique),
    kind: ($ptype | kind)
  };

# vexed: a suppressed finding with the VEX status and justification the scanner gives.
def vexed($status; $justification): . + {status: ($status | clean), justification: ($justification | clean)};

def cve($related): if startswith("CVE-") then . else ([$related[] | select(startswith("CVE-"))][0] // .) end;

def grype_finding:
  [.relatedVulnerabilities[]?.id | strings] as $related
  | finding(.vulnerability.id // "" | tostring | cve($related); .vulnerability.severity; .artifact.name;
    .artifact.version; [.vulnerability.fix.versions[]?]; [.artifact.locations[]?.path]; .artifact.type);

# Grype names a Go finding by its GO- ID, Trivy by its CVE, so Grype's takes the CVE
# from relatedVulnerabilities. Grype lists what a VEX document suppressed under
# ignoredMatches, with the status but not the justification.
def grype:
  {
    findings: [.matches[]? | grype_finding],
    suppressed: [.ignoredMatches[]? | [.appliedIgnoreRules[]?["vex-status"] | strings][0] as $status
      | grype_finding | vexed($status; "")]
  };

# A language package's Target is the file it was found in; an OS package's names the image.
def trivy_finding($result):
  finding(.VulnerabilityID; .Severity; .PkgName; .InstalledVersion; [.FixedVersion // "" | tostring | splits(", *")];
    [if $result.Class == "lang-pkgs" then $result.Target else empty end]; $result.Type);

# Trivy lists what a VEX document suppressed under ExperimentalModifiedFindings, given
# --show-suppressed; for VEX its Statement is the justification.
def trivy:
  {
    findings: [.Results[]? as $result | $result.Vulnerabilities[]? | trivy_finding($result)],
    suppressed: [.Results[]? as $result | $result.ExperimentalModifiedFindings[]? | . as $modified
      | .Finding // {} | trivy_finding($result) | vexed($modified.Status; $modified.Statement)]
  };

def version: sub("@.*$"; "") | split(":") | if length > 1 then last else "" end | clean;

def scanners: ["grype", "trivy"];

def arch: sub("^linux/"; "");

def objects_or_absent: . == null or (type == "array" and all(.[]; type == "object"));

# A Grype match, or a Trivy result entry, of the shape each scanner writes: an empty or
# truncated entry would otherwise read as a clean scan.
def grype_match: type == "object" and (.vulnerability | type == "object") and (.artifact | type == "object");

def trivy_result:
  type == "object"
  and (.Target | type == "string" and . != "")
  and (.Class | type == "string" and . != "")
  and (.Type | type == "string")
  and (.Vulnerabilities | objects_or_absent)
  and (.ExperimentalModifiedFindings | objects_or_absent);

# valid($scanner; $ref; $platform): whether a result is $scanner's own output for
# exactly $ref on $platform. An empty object, another tool's output or another image's
# must never count as a clean scan. An image always yields Trivy results (its OS
# packages and binaries), so none at all reads as a scan that did not finish.
def valid($scanner; $ref; $platform):
  type == "object"
  and if $scanner == "grype" then
      (.matches | type == "array" and all(.[]; grype_match))
      and (.ignoredMatches == null or (.ignoredMatches | type == "array" and all(.[]; grype_match)))
      and .descriptor.name == "grype"
      and .source.type == "image"
      and (.source.target.userInput | type == "string" and sub("^registry:"; "") == $ref)
      and .source.target.architecture == ($platform | arch)
    elif $scanner == "trivy" then
      .SchemaVersion == 2
      and .ArtifactType == "container_image"
      and .ArtifactName == $ref
      and (.Results | type == "array" and length > 0 and all(.[]; trivy_result))
      and .Metadata.ImageConfig.architecture == ($platform | arch)
    else false end;

def normalised($scanner): if $scanner == "grype" then grype else trivy end;

# verdicts: an OpenVEX document's status and justification for each vulnerability,
# under every name a scanner may give it: its name, its @id's last part and its aliases.
def verdicts:
  [.statements[]? | select(type == "object")
    | {status: (.status | clean), justification: (.justification | clean)} as $verdict
    | .vulnerability | select(type == "object")
    | (.name, (.["@id"] // "" | tostring | split("/") | last), .aliases[]?) | strings | select(. != "")
    | {key: ., value: $verdict}]
  | reverse | from_entries;

# justified: a suppressed finding with the signed document's verdict, where it has one.
def justified($verdicts):
  ($verdicts[.id] // {}) as $verdict
  | .status = ($verdict.status // .status) | .justification = ($verdict.justification // .justification);

# summary: the release and each scan, from $files: release.json, IMAGE.openvex.json and
# each SCANNER-IMAGE-ARCH.json that finished. A scan is ok, missing, or invalid when its
# file is not that scanner's result for that image and platform or cannot be read; one
# bad scan never stops the others' findings reaching the badge, report and alert.
def summary($files; $date; $grype_image; $trivy_image; $platforms):
  $files["release.json"] as $release
  | {
      tag: ($release.tag | clean),
      date: ($date | clean),
      platforms: [$platforms[] | arch | clean],
      scanners: [{name: "grype", version: ($grype_image | version)}, {name: "trivy", version: ($trivy_image | version)}],
      images: [$release.images[] | .name as $name | .ref as $ref
        | ($files["\($name).openvex.json"] // {} | verdicts) as $verdicts | {
        name: ($name | clean),
        ref: ($ref | clean),
        scans: [scanners[] as $scanner | $platforms[] as $platform
          | "\($scanner)-\($name)-\($platform | arch).json" as $file
          | {scanner: $scanner, platform: ($platform | arch | clean)}
            + if ($files | has($file) | not) then {status: "missing", findings: [], suppressed: []}
              else
                try (
                  if $files[$file] | valid($scanner; $ref; $platform) | not then error("not this scan's result")
                  else {status: "ok"} + ($files[$file] | normalised($scanner) | .suppressed |= map(justified($verdicts)))
                  end
                ) catch {status: "invalid", findings: [], suppressed: []}
              end]
      }]
    };

def counts:
  (reduce .[] as $f ({}; .[$f.severity] += 1)) as $c
  | reduce severities[] as $s ({}; .[$s] = ($c[$s] // 0));

# A scanner reports a vulnerability once for each file it is in, so the report and
# badges count it once per package and version.
def finding_key: [.id, .package, .installed];

def distinct: group_by(finding_key) | map(min_by(.severity | rank));

def first_set: map(select(. != null and . != "")) | first // "";

# combined(f): an image's findings in f from every scan that finished, one per
# vulnerability and package, with each file, scanner and platform that found it and
# the highest severity any gave it.
def combined(f):
  [.scans[] | select(.status == "ok") | .scanner as $scanner | .platform as $platform
    | f[] | . + {scanner: $scanner, platform: $platform}]
  | group_by(finding_key)
  | map(.[0] + {
      severity: (map(.severity) | min_by(rank)),
      fixed: (map(.fixed[]) | unique),
      where: (map(.where[]) | unique),
      kind: (map(.kind) | first_set),
      status: (map(.status) | first_set),
      justification: (map(.justification) | first_set),
      scanners: (map(.scanner) | unique),
      platforms: (map(.platform) | unique)
    } | del(.scanner, .platform))
  | sort_by((.severity | rank), .id, .package);

def merged: combined(.findings);

# suppressions: what a signed VEX statement kept off an image's findings.
def suppressions: combined(.suppressed);

def outcome: {missing: "did not finish", invalid: "gave no result for this image and platform"}[.];

# incomplete: each scan an image lacks, one line per scan.
def incomplete:
  .images[] as $image
  | $image.scans[] | select(.status != "ok") | "\($image.name): \(.scanner) \(.platform) \(.status | outcome)";

def component: if . == "g0efilter" then "agent" else ltrimstr("g0efilter-") end;

def badge_label($name; $platforms): "\($name | component) vulns (\($platforms | join(", ")))";

def xml: tostring | gsub("&"; "&amp;") | gsub("<"; "&lt;") | gsub(">"; "&gt;") | gsub("\""; "&quot;");

# Verdana's advance widths at 11px, which badges are drawn in; textLength fits the text
# to them where a reader's font differs, as shields.io's badges do.
def glyphs:
  {" ": 3.87, "(": 4.55, ")": 4.55, ",": 3.64, "-": 4.93, ".": 3.64, ":": 4.93,
   "a": 6.66, "b": 6.86, "c": 5.73, "d": 6.86, "e": 6.62, "f": 3.87, "g": 6.86, "h": 6.97, "i": 3.01,
   "j": 3.79, "k": 6.51, "l": 3.01, "m": 10.7, "n": 6.97, "o": 6.67, "p": 6.86, "q": 6.86, "r": 4.69,
   "s": 5.73, "t": 4.33, "u": 6.97, "v": 6.51, "w": 8.98, "x": 6.51, "y": 6.51, "z": 5.77};

def text_width: [explode[] | [.] | implode | glyphs[.] // 7] | add // 0 | . * 10 | round / 10;

def severity_colours: {critical: "#e05d44", high: "#fe7d37", medium: "#dfb317", low: "#a4a61d", unknown: "#9f9f9f"};

# svg($sections): a flat badge of {text, colour} sections laid side by side.
def svg($sections):
  [foreach ($sections[] | . + {width: ((.text | text_width) + 10 | ceil)}) as $section (0; . + $section.width;
    $section + {x: (. - $section.width)})] as $laid
  | ($laid | map(.width) | add) as $total
  | ($sections | map(.text) | join(" | ") | xml) as $label
  | [
      "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"\($total)\" height=\"20\" role=\"img\" aria-label=\"\($label)\">",
      "<title>\($label)</title>",
      "<linearGradient id=\"s\" x2=\"0\" y2=\"100%\"><stop offset=\"0\" stop-color=\"#bbb\" stop-opacity=\".1\"/>"
        + "<stop offset=\"1\" stop-opacity=\".1\"/></linearGradient>",
      "<clipPath id=\"r\"><rect width=\"\($total)\" height=\"20\" rx=\"3\" fill=\"#fff\"/></clipPath>",
      "<g clip-path=\"url(#r)\">",
      ($laid[] | "<rect x=\"\(.x)\" width=\"\(.width)\" height=\"20\" fill=\"\(.colour)\"/>"),
      "<rect width=\"\($total)\" height=\"20\" fill=\"url(#s)\"/>",
      "</g>",
      "<g fill=\"#fff\" text-anchor=\"middle\" font-family=\"Verdana,Geneva,DejaVu Sans,sans-serif\""
        + " text-rendering=\"geometricPrecision\" font-size=\"11\">",
      ($laid[] | (.x + .width / 2) as $middle | (.text | text_width) as $length | (.text | xml) as $text
        | "<text x=\"\($middle)\" y=\"15\" fill=\"#010101\" fill-opacity=\".3\" textLength=\"\($length)\">\($text)</text>",
          "<text x=\"\($middle)\" y=\"14\" textLength=\"\($length)\">\($text)</text>"),
      "</g>",
      "</svg>"
    ]
  | join("\n");

def grey: "#9f9f9f";

# badge: an image's counts, a section per severity in its own colour, then the day it
# was scanned, so a badge the workflow stopped updating shows its age. A scan that gave
# no result adds "incomplete": the counts cover only the scans that finished.
def badge($name):
  .platforms as $platforms
  | .date as $date
  | .images[] | select(.name == $name) | (merged | counts) as $counts
  | ([.scans[] | select(.status != "ok")] | length > 0) as $incomplete
  | svg([{text: badge_label($name; $platforms), colour: "#555"}]
      + [severities[] as $s | select($s != "unknown" or $counts[$s] > 0)
          | {text: "\($s) \($counts[$s])", colour: severity_colours[$s]}]
      + [{text: (if $incomplete then "incomplete \($date)" else $date end), colour: grey}]);

# unverified_badge: no image was scanned, as the release's VEX documents did not verify.
def unverified_badge($name; $platforms; $date):
  svg([{text: badge_label($name; [$platforms[] | arch]), colour: "#555"},
    {text: "unverified \($date | clean)", colour: grey}]);

def title: (.[0:1] | ascii_upcase) + .[1:];

def code: "`\(.)`";

# advisory: an ID linked to its OSV entry, which covers CVE, GO and GHSA IDs alike.
def advisory: if test("^[A-Z]+-[0-9A-Za-z-]+$") then "[\(code)](https://osv.dev/vulnerability/\(.))" else code end;

def found_in: [.where[] | code] + (if .kind == "" then [] else ["(\(.kind))"] end) | join(" ");

def finding_rows:
  "| Severity | Vulnerability | Package | Installed | Fixed in | Found in | Found by | Platforms |",
  "| --- | --- | --- | --- | --- | --- | --- | --- |",
  (.[] | "| \(.severity) | \(.id | advisory) | \(.package | code) | \(.installed | code)"
    + " | \(if .fixed == [] then "" else .fixed | map(code) | join(", ") end) | \(found_in)"
    + " | \(.scanners | map(title) | join(", ")) | \(.platforms | join(", ")) |");

def suppressed_rows:
  "| Severity | Vulnerability | Package | Installed | Status | Justification | Found in | Found by | Platforms |",
  "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
  (.[] | "| \(.severity) | \(.id | advisory) | \(.package | code) | \(.installed | code)"
    + " | \(.status) | \(if .justification == "" then "" else .justification | code end) | \(found_in)"
    + " | \(.scanners | map(title) | join(", ")) | \(.platforms | join(", ")) |");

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
        ($image.scans[] | (.findings | distinct | counts) as $c
          | "| \(.scanner | title) \($versions[.scanner]) | \(.platform) | "
            + if .status == "ok" then
                "\($c.critical) | \($c.high) | \($c.medium) | \($c.low) | \($c.unknown) | \(.suppressed | distinct | length) |"
              else "\(.status | outcome) | | | | | |" end),
        "",
        (if [$image.scans[] | select(.status != "ok")] == [] then empty
          else "Incomplete: a scan above gave no result, so this image may have findings not listed.", "" end),
        "### Findings",
        "",
        (($image | merged) as $findings
          | if ($findings | length) == 0 then "No known vulnerabilities in the scans that finished."
            else $findings | finding_rows end),
        (($image | suppressions) as $suppressed
          | if ($suppressed | length) == 0 then empty
            else "", "### Suppressed by VEX", "",
              "The image's signed OpenVEX document gives each of these the status and justification shown.",
              "", ($suppressed | suppressed_rows) end)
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
