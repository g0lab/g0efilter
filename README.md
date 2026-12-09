# Image vulnerability scans

g0efilter v0.11.3, scanned 2026-12-09 for linux/amd64 and linux/arm64 by Grype v0.122.1 and Trivy 0.77.0, with each image's signed OpenVEX document applied. Every run is listed under [Image Scan](https://github.com/g0lab/g0efilter/actions/workflows/image-scan.yaml); to repeat a scan, see [Vulnerabilities and VEX](https://github.com/g0lab/g0efilter/blob/main/docs/verifying.md#vulnerabilities-and-vex).

## g0efilter

`ghcr.io/g0lab/g0efilter@sha256:4708fbc6cb9e21188cbbc06baef8d2351d362e7376c9d4b525a9ca736db7363a`, the same digest on Docker Hub.

| Scanner | Platform | Critical | High | Medium | Low | Unknown | Suppressed by VEX |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Grype v0.122.1 | amd64 | 0 | 0 | 0 | 0 | 0 | 0 |
| Grype v0.122.1 | arm64 | 0 | 0 | 0 | 0 | 0 | 0 |
| Trivy 0.77.0 | amd64 | 0 | 0 | 0 | 0 | 16 | 0 |
| Trivy 0.77.0 | arm64 | 0 | 0 | 0 | 0 | 16 | 0 |

### Findings

| Severity | Vulnerability | Package | Installed | Fixed in | Found in | Found by | Platforms |
| --- | --- | --- | --- | --- | --- | --- | --- |
| unknown | [`CVE-2026-97044`](https://osv.dev/vulnerability/CVE-2026-97044) | `golang.org/x/net` | `v0.63.0` | `0.64.0` | `/app/g0efilter` `/app/g0efilter-grants` (go) | Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97044`](https://osv.dev/vulnerability/CVE-2026-97044) | `stdlib` | `1.27.4` | `1.26.12`, `1.27.5` | `/app/g0efilter` `/app/g0efilter-grants` (go) | Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97047`](https://osv.dev/vulnerability/CVE-2026-97047) | `golang.org/x/net` | `v0.63.0` | `0.64.0` | `/app/g0efilter` `/app/g0efilter-grants` (go) | Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97047`](https://osv.dev/vulnerability/CVE-2026-97047) | `stdlib` | `1.27.4` | `1.26.12`, `1.27.5` | `/app/g0efilter` `/app/g0efilter-grants` (go) | Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97048`](https://osv.dev/vulnerability/CVE-2026-97048) | `stdlib` | `1.27.4` | `1.26.12`, `1.27.5` | `/app/g0efilter` `/app/g0efilter-grants` (go) | Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97049`](https://osv.dev/vulnerability/CVE-2026-97049) | `stdlib` | `1.27.4` | `1.26.12`, `1.27.5` | `/app/g0efilter` `/app/g0efilter-grants` (go) | Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97050`](https://osv.dev/vulnerability/CVE-2026-97050) | `stdlib` | `1.27.4` | `1.27.5` | `/app/g0efilter` `/app/g0efilter-grants` (go) | Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97053`](https://osv.dev/vulnerability/CVE-2026-97053) | `stdlib` | `1.27.4` | `1.26.12`, `1.27.5` | `/app/g0efilter` `/app/g0efilter-grants` (go) | Trivy | amd64, arm64 |

## g0efilter-controller

`ghcr.io/g0lab/g0efilter-controller@sha256:e88bb3f8d708fbf7bba8573f2ffa4944012f8f25b200ad1b0780f7d543083fd1`, the same digest on Docker Hub.

| Scanner | Platform | Critical | High | Medium | Low | Unknown | Suppressed by VEX |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Grype v0.122.1 | amd64 | 0 | 0 | 0 | 0 | 0 | 0 |
| Grype v0.122.1 | arm64 | 0 | 0 | 0 | 0 | 0 | 0 |
| Trivy 0.77.0 | amd64 | 0 | 0 | 0 | 0 | 8 | 0 |
| Trivy 0.77.0 | arm64 | 0 | 0 | 0 | 0 | 8 | 0 |

### Findings

| Severity | Vulnerability | Package | Installed | Fixed in | Found in | Found by | Platforms |
| --- | --- | --- | --- | --- | --- | --- | --- |
| unknown | [`CVE-2026-97044`](https://osv.dev/vulnerability/CVE-2026-97044) | `golang.org/x/net` | `v0.63.0` | `0.64.0` | `/g0efilter-controller` (go) | Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97044`](https://osv.dev/vulnerability/CVE-2026-97044) | `stdlib` | `1.27.4` | `1.26.12`, `1.27.5` | `/g0efilter-controller` (go) | Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97047`](https://osv.dev/vulnerability/CVE-2026-97047) | `golang.org/x/net` | `v0.63.0` | `0.64.0` | `/g0efilter-controller` (go) | Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97047`](https://osv.dev/vulnerability/CVE-2026-97047) | `stdlib` | `1.27.4` | `1.26.12`, `1.27.5` | `/g0efilter-controller` (go) | Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97048`](https://osv.dev/vulnerability/CVE-2026-97048) | `stdlib` | `1.27.4` | `1.26.12`, `1.27.5` | `/g0efilter-controller` (go) | Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97049`](https://osv.dev/vulnerability/CVE-2026-97049) | `stdlib` | `1.27.4` | `1.26.12`, `1.27.5` | `/g0efilter-controller` (go) | Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97050`](https://osv.dev/vulnerability/CVE-2026-97050) | `stdlib` | `1.27.4` | `1.27.5` | `/g0efilter-controller` (go) | Trivy | amd64, arm64 |
| unknown | [`CVE-2026-97053`](https://osv.dev/vulnerability/CVE-2026-97053) | `stdlib` | `1.27.4` | `1.26.12`, `1.27.5` | `/g0efilter-controller` (go) | Trivy | amd64, arm64 |
