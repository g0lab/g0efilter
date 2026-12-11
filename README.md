# Image vulnerability scans

g0efilter v0.11.4, scanned 2026-12-11 for linux/amd64 and linux/arm64 by Grype v0.122.1 and Trivy 0.77.0, with each image's signed OpenVEX document applied. Every run is listed under [Image Scan](https://github.com/g0lab/g0efilter/actions/workflows/image-scan.yaml); to repeat a scan, see [Vulnerabilities and VEX](https://github.com/g0lab/g0efilter/blob/main/docs/verifying.md#vulnerabilities-and-vex).

## g0efilter

`ghcr.io/g0lab/g0efilter@sha256:eca8c371de1235aac367ba87cdecdd308bfcd7c5f23c551739b3b0cd7eb11a0e`, the same digest on Docker Hub.

| Scanner | Platform | Critical | High | Medium | Low | Unknown | Suppressed by VEX |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Grype v0.122.1 | amd64 | 0 | 0 | 0 | 0 | 1 | 0 |
| Grype v0.122.1 | arm64 | 0 | 0 | 0 | 0 | 1 | 0 |
| Trivy 0.77.0 | amd64 | 0 | 0 | 0 | 0 | 2 | 0 |
| Trivy 0.77.0 | arm64 | 0 | 0 | 0 | 0 | 2 | 0 |

### Findings

| Severity | Vulnerability | Package | Installed | Fixed in | Found in | Found by | Platforms |
| --- | --- | --- | --- | --- | --- | --- | --- |
| unknown | [`CVE-2026-97044`](https://osv.dev/vulnerability/CVE-2026-97044) | `golang.org/x/net` | `v0.63.0` | `0.64.0` | `/app/g0efilter` `/app/g0efilter-grants` (go) | Grype, Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97047`](https://osv.dev/vulnerability/CVE-2026-97047) | `golang.org/x/net` | `v0.63.0` | `0.64.0` | `/app/g0efilter` `/app/g0efilter-grants` (go) | Trivy | amd64, arm64 |

## g0efilter-controller

`ghcr.io/g0lab/g0efilter-controller@sha256:9613b1dd2c10f23a53cd6cd70b2c872efec93db1826abef5f419821fb393b0bd`, the same digest on Docker Hub.

| Scanner | Platform | Critical | High | Medium | Low | Unknown | Suppressed by VEX |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Grype v0.122.1 | amd64 | 0 | 0 | 0 | 0 | 1 | 0 |
| Grype v0.122.1 | arm64 | 0 | 0 | 0 | 0 | 1 | 0 |
| Trivy 0.77.0 | amd64 | 0 | 0 | 0 | 0 | 2 | 0 |
| Trivy 0.77.0 | arm64 | 0 | 0 | 0 | 0 | 2 | 0 |

### Findings

| Severity | Vulnerability | Package | Installed | Fixed in | Found in | Found by | Platforms |
| --- | --- | --- | --- | --- | --- | --- | --- |
| unknown | [`CVE-2026-97044`](https://osv.dev/vulnerability/CVE-2026-97044) | `golang.org/x/net` | `v0.63.0` | `0.64.0` | `/g0efilter-controller` (go) | Grype, Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97047`](https://osv.dev/vulnerability/CVE-2026-97047) | `golang.org/x/net` | `v0.63.0` | `0.64.0` | `/g0efilter-controller` (go) | Trivy | amd64, arm64 |
