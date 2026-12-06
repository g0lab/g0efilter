# Image scan fixtures

Real output of the scanners `.github/workflows/image-scan.yaml` pins (Grype v0.122.1,
Trivy 0.77.0, by digest), run as `.github/scripts/image-scan.sh` runs them on
`ghcr.io/g0lab/g0efilter` releases, then trimmed with `jq` to the fields the scan reads
and a few findings. Field names and shapes are the scanners' own.

| File | Release | Platform | VEX applied |
| --- | --- | --- | --- |
| `grype-v0.11.2-amd64.json` | v0.11.2 | linux/amd64 | the release's |
| `trivy-v0.11.2-arm64.json` | v0.11.2 | linux/arm64 | the release's |
| `grype-v0.10.0-amd64.json` | v0.10.0 | linux/amd64 | none (the release has none) |
| `trivy-v0.10.0-amd64.json` | v0.10.0 | linux/amd64 | none (the release has none) |
| `grype-v0.10.0-amd64-vex.json` | v0.10.0 | linux/amd64 | `v0.10.0-test.openvex.json` |
| `trivy-v0.10.0-amd64-vex.json` | v0.10.0 | linux/amd64 | `v0.10.0-test.openvex.json` |

`v0.10.0-test.openvex.json` is a test document, shaped as govulncheck and
`scripts/vex.jq` write one, that suppresses a single finding, so the `-vex` files
hold real suppressed findings and the files each finding was found in.

Recapture them after a scanner's output format changes, when a bump of its pin fails
`tests/repo/image_scan_test.go`.
