#!/usr/bin/env bash
# dockerhub-description.sh FILE REPOSITORY...: sets each Docker Hub repository's full
# description to FILE, as DOCKERHUB_USERNAME with the token in DOCKERHUB_TOKEN.
set -euo pipefail

# Docker Hub refuses a longer full_description; a truncated one would end mid-sentence.
max_bytes=25000
api="https://hub.docker.com/v2"

fail() {
  echo "::error::dockerhub-description: $*" >&2
  exit 1
}

[ "$#" -ge 2 ] || fail "usage: dockerhub-description.sh FILE REPOSITORY..."
file="$1"
shift

[ -n "${DOCKERHUB_USERNAME:-}" ] || fail "DOCKERHUB_USERNAME is not set"
[ -n "${DOCKERHUB_TOKEN:-}" ] || fail "DOCKERHUB_TOKEN is not set"
[ -s "$file" ] || fail "$file is missing or empty"
size="$(wc -c < "$file")"
[ "$size" -le "$max_bytes" ] || fail "$file is $size bytes; Docker Hub takes at most $max_bytes"
for repository in "$@"; do
  [[ "$repository" =~ ^[a-z0-9]+([._-][a-z0-9]+)*/[a-z0-9]+([._-][a-z0-9]+)*$ ]] ||
    fail "$repository is not a Docker Hub NAMESPACE/NAME"
done

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
request=(curl --proto '=https' --tlsv1.2 --retry 3 --fail-with-body -sS -H 'Content-Type: application/json')

# SECURITY: the token and the access token it buys never reach a command line, where
# any process could read them: jq reads the environment, and curl a 0600 header file.
if ! response="$(jq -n '{identifier: env.DOCKERHUB_USERNAME, secret: env.DOCKERHUB_TOKEN}' |
  "${request[@]}" --data @- "$api/auth/token")"; then
  fail "Docker Hub refused the token: $response"
fi
token="$(jq -r '.access_token // empty' <<< "$response")"
[ -n "$token" ] || fail "Docker Hub returned no access token"
echo "::add-mask::$token"
(umask 077 && printf 'Authorization: Bearer %s\n' "$token" > "$tmp/headers")

for repository in "$@"; do
  if ! response="$(jq -n --rawfile description "$file" '{full_description: $description}' |
    "${request[@]}" -X PATCH -H @"$tmp/headers" --data @- "$api/repositories/$repository")"; then
    fail "updating $repository failed: $response"
  fi
  jq -e --rawfile description "$file" '.full_description == $description' <<< "$response" > /dev/null ||
    fail "Docker Hub did not store the description for $repository"
  echo "updated $repository"
done
