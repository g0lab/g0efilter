# AGENTS.md

g0efilter is a Go egress-filtering sidecar with Kubernetes packaging, a controller, and a GitHub Action.

## Repository

* `agent/` and `controller/` are separate Go modules joined by the committed root `go.work`. The split keeps `controller-runtime` out of the agent's production dependency tree. The controller reads rules and DNS upstreams with `agent/policy` through a local `replace`, so it never renders an entry the agent refuses; never give it a validator of its own for what the agent already checks.
* `grants/` is the grant approval service, relay and MCP server (`g0efilter-grants`), a separate module for its OIDC and JOSE dependencies. It imports the agent's grant rules through a local `replace`, so both always agree on what a grant may name; `grants/api/` specifies its HTTP APIs, and tests check every documented operation is served.
* Releases publish one agent image holding both `/app/g0efilter` and `/app/g0efilter-grants`. Never give the grants binary a file capability: the approver and relay run it with none, and E2E phase 15 checks it starts that way.
* `deploy/` contains the Kustomize, Helm, and Helm post-renderer implementations. They must inject the same sidecar configuration. `deploy/mandatory` is the opt-in admission policy for mandatory filtering; the controller chart renders the same objects, and `tests/manifests/mandatory_test.go` checks they match.
* `tests/` is a Go module for manifest and repository-wide tests; nested `tests/e2e/` remains isolated.

Prefer inspecting the repository tree over maintaining detailed package lists here.

## Build and Test

Run the canonical script for the files you changed:

```sh
scripts/test-go.sh       # Go generation, tests, vet, lint, govulncheck
scripts/test-action.sh   # GitHub Action
scripts/test-fuzz.sh     # every Go fuzz target: FUZZTIME each, or FUZZ_BUDGET in all
scripts/test-kernel.sh   # nftables netlink against a real kernel, in Docker
```

`scripts/test-go.sh` includes the controller's envtest suite, vet, lint, and a
generated-file drift check. It installs envtest assets for the Kubernetes release
it pins in `ENVTEST_K8S_VERSION`, using the module's pinned `setup-envtest` tool.
Renovate moves that pin in the k8s.io and controller-runtime group.

`VERSION` pins the release referenced by every manifest, doc and the injected
sidecar image. It holds plain SemVer; tags carry a `v`. Change it only with
`scripts/set-version.sh [X.Y.Z]`, which defaults to the next patch and also bumps
the Helm chart version.

The `.devcontainer/` contains the supported primary toolchain.

## Generated Files

After changing `controller/api/`, run:

```sh
scripts/gen-controller.sh
```

Commit its generated changes: deepcopy methods, CRDs, controller RBAC, and Helm
CRD templates.

## End-to-End Tests

Run E2E tests from `tests/e2e/`:

```sh
E2E_FILTER_MODE=https go test -count=1 -v -p 1 -parallel=1 -timeout=35m ./...
```

Also test `dns` or `dns-strict` when relevant.

Always use `-count=1`; these tests use external container state and must not be cached.

After changing agent code, rebuild test images with:

```sh
E2E_BUILD=force
```

Use `-run` to select a suite when appropriate. See `tests/e2e/README.md` for details.

## Project Rules

* Always update README, `docs/`, and `examples/` when changing user-facing behavior, configuration, or Action inputs.
* Always add E2E coverage for significant changes to runtime, networking, security, or cross-component behavior.
* Never bind a port in a test to check whether a server is up; connect to it or wait for a signal it emits after binding. Prefer binding `127.0.0.1:0` and holding the listener over reserving a port and releasing it.
* Always keep sidecar configuration identical in `deploy/kustomize`, `deploy/helm` and the controller's injecting webhook; `tests/manifests/` and `controller/internal/webhook/parity_test.go` check this.
* Never narrate code, add section banners, or repeat a function's name back at it; comment only on non-obvious constraints, security decisions, or workarounds.
* Never write a Go implementation comment longer than two lines. Exported declarations outside test files, CRD fields, generated files and tool directives are exempt. A block opening with `SECURITY:`, `CONCURRENCY:` or `COMPAT:` may use up to eight prose lines; `tests/repo/comments_test.go` checks the Go comments a change touches. Other languages follow the same preference but are left to review.
* Always reread the comments you added before finishing and delete the ones the code already explains.
* Never use Unicode unless required by the file, fixture, or domain; use ASCII.
* Go code and comments use US spelling: `misspell` runs with `locale: US` (`.golangci.yaml`).
