# Contributing

Thanks for helping improve g0efilter.

## Before you start

Discuss large features or filtering changes in an issue first. Small fixes,
documentation, and tests can go straight to a pull request.

The supported dev container provides Go, Node, `golangci-lint`, and Docker.
For a local setup, follow the versions pinned by `go.work` and `action.yml`.
Docker with the Compose plugin is required only for end-to-end tests.

## AI usage

AI tools are welcome, but you must understand, review, and test their changes.

## Pull requests

Keep pull requests small and focused.

Use a conventional title when practical:

```text
fix(scope): short description
```

Explain what changed, why, and which checks you ran. Note any skipped or failed
checks.

CI runs the Go suite on every pull request and every push to `main`. The costly
E2E and Action suites run on a pull request only when it touches their paths
(`.github/scripts/suite-relevant.sh`), and never again on the push to `main`;
the release pull request runs them all.

## Validation

The agent, controller, grants service, and test suites have separate Go modules. The committed
`go.work` joins them for local development, while the canonical scripts test each
module independently.

Run the script for each area you changed.

```sh
scripts/test-go.sh       # Go generation, tests, vet, lint, govulncheck, manifest checks
scripts/test-action.sh   # GitHub Action scripts and tests
```

`scripts/test-go.sh` runs the controller's envtest suite and installs its test
assets with the module's pinned `setup-envtest` tool. It requires
`golangci-lint` and `jq`; workflow, script and chart linting also use `actionlint`,
`shellcheck` and `helm` when installed and report a skip otherwise.
`scripts/install-tools.sh` installs the pinned versions of them that CI uses. To run only the controller suite,
replace `X.Y.Z` with `ENVTEST_K8S_VERSION` from [scripts/test-go.sh](scripts/test-go.sh):

```sh
KUBEBUILDER_ASSETS="$(GOWORK=off go -C controller tool setup-envtest use -p path X.Y.Z)" \
  GOWORK=off go -C controller test ./...
```

Parser, policy, and rendering changes should also get a fuzz run.
`scripts/test-go.sh` exercises each target's seed corpus; this mutates them:

```sh
FUZZTIME=1m scripts/test-fuzz.sh
```

`FUZZTIME` is per target; `FUZZ_BUDGET=25m` instead splits 25 minutes evenly across
every target. A crash is written to `testdata/fuzz/<Target>/` next to the target.
Turn it into a named unit test or inline fuzz seed; generated corpus files are
ignored. CI fuzzes nightly in `.github/workflows/fuzz.yaml`, within a fixed budget.

Run the relevant end-to-end modes for runtime, networking, security, or
cross-component changes. They need Docker:

```sh
cd tests/e2e
E2E_FILTER_MODE=https      go test -count=1 -v -p 1 -parallel=1 -timeout=35m ./...
E2E_FILTER_MODE=dns        go test -count=1 -v -p 1 -parallel=1 -timeout=35m ./...
E2E_FILTER_MODE=dns-strict go test -count=1 -v -p 1 -parallel=1 -timeout=35m ./...
```

Images build automatically when missing; use `E2E_BUILD=force` after changing
agent code. Controller, webhook, or Kubernetes packaging changes should also run
the opt-in Kubernetes phases. See `tests/e2e/README.md` for the command, modes,
and suite selection.

## Comments

Explain why, not what the code already says, and keep implementation comments
to two lines. Exported declarations, CRD field documentation, generated files
and tool directives are exempt: they are API documentation and are expected to
run longer. A block carrying a `SECURITY:`, `CONCURRENCY:` or `COMPAT:`
paragraph may run longer too, where the constraint is what needs the room.
Tutorials and background belong in `docs/`.

`tests/repo/comments_test.go` enforces this for Go, using the AST so it can
tell a doc comment from an implementation one. It checks only the blocks a
change adds or edits against the merge base, so unrelated work never has to fix
the backlog, and it fails rather than skips if git cannot say what changed.
Shell, YAML and template comments follow the same preference but are not
enforced: a hand-written scanner mistook `#` inside multiline strings for
comments.

A length check only stops paragraphs; review still has to catch ten
unnecessary one-line comments.

## Generated files

After changing `controller/api/`, run `scripts/gen-controller.sh` and commit the
generated deepcopy methods, CRDs, controller RBAC, and Helm CRD templates.

## Releasing

1. Run the **Prepare Release** workflow (blank for the next patch). It opens a pull
   request that runs `scripts/set-version.sh`. That changes `VERSION`, so the
   pull request runs every suite, not only those its paths touch. The workflow
   opens it with `GITHUB_TOKEN`, so GitHub holds those runs until someone with write
   access selects **Approve workflows to run** in its merge box. Merge it once they
   pass; if GitHub says the branch is out of date, update it first.
2. Run **Tag Release** with that version. It tags the latest `main` as `vX.Y.Z`
   only if that is exactly the tree the release pull request's checks passed on.
   If something merged in between, it refuses: run **CI (Go)**, **Tests** and
   **Action Tests** on `main` by hand, then rerun Tag Release once they pass.
3. The tag starts **Release** (`release.yaml`). `release-build.yaml` builds, signs
   and attests everything into a draft release, with the images pushed only under
   `vX.Y.Z`. Once
   `scripts/release.sh verify` passes, it publishes the draft, moves the images'
   `vMAJOR` and `latest` tags, updates the Helm index on `gh-pages`, and moves the
   `vMAJOR` git tag. Once the build ends, however it ended, Release runs
   **Image Scan** on the latest release.

If a job fails before **Verify and publish** has published the release, nothing
users follow has moved: the release is still a draft and the images exist only
under `vX.Y.Z`. Fix the cause and re-run the failed jobs; the draft step refreshes
the existing draft rather than adding another. To abandon the release, delete the
draft (`gh release delete vX.Y.Z`) and cut the next patch.

Once the release is published, its assets describe the digests it shipped, and the
build steps refuse to run again. If moving `vMAJOR` and `latest` or updating the
Helm index failed, re-run only the failed jobs: they reuse the verified digests, and
publishing an already published release is skipped. Never re-run the whole
workflow, and never move or reuse a `vX.Y.Z` tag; to change a published release,
cut the next patch.

## Security

Report vulnerabilities privately as described in
[Security](SECURITY.md#report-a-vulnerability).
