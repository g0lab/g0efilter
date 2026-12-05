#!/usr/bin/env bash
# Runs every Go fuzz target in turn; Go fuzzes one target at a time.
#
#   scripts/test-fuzz.sh                     # short smoke run, 20s per target
#   FUZZTIME=5m scripts/test-fuzz.sh         # 5m per target
#   FUZZ_BUDGET=25m scripts/test-fuzz.sh     # 25m in all, split evenly across the targets
#   FUZZTIME=2m scripts/test-fuzz.sh filter  # only packages matching "filter"
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FILTER="${1:-}"
BUDGET="${FUZZ_BUDGET:-}"

if [ -n "$BUDGET" ] && [ -n "${FUZZTIME:-}" ]; then
  echo "set FUZZTIME (per target) or FUZZ_BUDGET (in all), not both" >&2
  exit 2
fi
if [ -n "$BUDGET" ] && [[ ! "$BUDGET" =~ ^[1-9][0-9]*[sm]$ ]]; then
  echo "FUZZ_BUDGET must be whole seconds or minutes, such as 900s or 25m (got '$BUDGET')" >&2
  exit 2
fi
FUZZTIME="${FUZZTIME:-20s}"

# Modules holding fuzz targets. go list scopes each one, so nested modules are not
# walked twice.
MODULES=("agent" "controller" "grants")

# Each entry is MODULE<TAB>IMPORTPATH<TAB>TARGET.
targets=()
for module in "${MODULES[@]}"; do
  while IFS=$'\t' read -r dir importpath; do
    if [ -n "$FILTER" ] && [[ "$importpath" != *"$FILTER"* ]]; then
      continue
    fi
    for target in $(grep -ho '^func Fuzz[A-Za-z0-9_]*' "$dir"/*_test.go 2>/dev/null | sed 's/^func //' | sort -u || true); do
      targets+=("$module"$'\t'"$importpath"$'\t'"$target")
    done
  done < <(cd "$module" && GOWORK=off go list -f '{{.Dir}}	{{.ImportPath}}' ./...)
done

if [ "${#targets[@]}" -eq 0 ]; then
  echo "no fuzz targets match '$FILTER'"
  exit 0
fi

# A budget bounds the whole run, so a new target shortens the others rather than
# lengthening the run.
if [ -n "$BUDGET" ]; then
  seconds="${BUDGET%[sm]}"
  [ "${BUDGET: -1}" = m ] && seconds=$((seconds * 60))
  FUZZTIME="$((seconds / ${#targets[@]}))s"
  [ "$FUZZTIME" != 0s ] || FUZZTIME=1s
  echo "FUZZ_BUDGET $BUDGET across ${#targets[@]} targets: $FUZZTIME each"
fi

failed=0
for entry in "${targets[@]}"; do
  IFS=$'\t' read -r module importpath target <<< "$entry"
  echo ">>> $importpath: $target ($FUZZTIME)"

  if ! (cd "$module" && GOWORK=off go test "$importpath" -run '^$' -fuzz "^${target}\$" -fuzztime="$FUZZTIME"); then
    failed=$((failed + 1))
  fi
done

if [ "$failed" -ne 0 ]; then
  echo "$failed fuzz target(s) failed; the reproducing input is under testdata/fuzz/"
  exit 1
fi

echo "all fuzz targets passed"
