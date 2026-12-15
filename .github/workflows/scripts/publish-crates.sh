#!/usr/bin/env bash
# Publish the publishable workspace crates to crates.io, in dependency order.
#
#   publish-crates.sh check <version> <plan>    no token; writes <plan>
#   publish-crates.sh publish <version> <plan>  CARGO_REGISTRY_TOKEN set
#
# `check` packages the crates with `cargo package --no-verify --locked` and
# reads each one's <version> from the sparse index:
#   - absent (the crate 404s, or lists no such version): the crate goes into
#     <plan>, one name per line;
#   - present with a `cksum` equal to the local .crate's sha256: skipped, so a
#     re-run after a partial release passes over the half that landed;
#   - present with any other `cksum`: refused, naming the crate and both
#     hashes, since the registry holds bytes this checkout does not produce;
#   - any other index answer, or an entry that does not parse: refused.
# `publish` runs `cargo publish --no-verify --locked` for each crate <plan>
# names. Nothing builds beside the token: the publish dry-run job
# (`publish-check`) is the verify build. `cargo publish` waits for each crate
# to appear in the index, so the next one resolves its intra-workspace
# dependencies.
#
# The four crates are packaged in one call: cargo then resolves their
# intra-workspace versions among themselves before any is published, and a
# lone crate would fail to resolve an unpublished dependency. The bytes are
# the same either way.
#
# Run from the repository root. CRATES_INDEX_URL overrides the sparse index,
# CARGO_BIN the cargo binary, and CARGO_TARGET_DIR is honoured as cargo does.
#
# `libid-tlsn` is absent: it carries a git dependency on `tlsn` (unpublished
# upstream) and is `publish = false`. Consumers take it as a git dependency on
# this repo's release tag.
set -euo pipefail

usage="usage: publish-crates.sh check|publish <version> <plan>"
mode="${1:?$usage}"
version="${2:?$usage}"
plan="${3:?$usage}"
cargo="${CARGO_BIN:-cargo}"
index="${CRATES_INDEX_URL:-https://index.crates.io}"

# Dependency order: crypto has no intra-workspace deps; transcript and limits
# are standalone; ceremony depends on crypto; signer dev-depends on crypto.
CRATES=(libid-crypto libid-transcript libid-ceremony libid-signer libid-limits)

# Sparse-index path for a crate name (all our names are >= 4 chars).
index_path() {
  local name="$1"
  printf '%s/%s/%s' "${name:0:2}" "${name:2:2}" "$name"
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# Prints the index `cksum` of <crate> <version>, or nothing when the registry
# has no such version. Fails on any answer other than 200 or 404.
published_cksum() {
  local crate="$1" body code
  body="$(mktemp)"
  # curl retries a timeout, a 429 and a 5xx, never a 404.
  if ! code="$(curl -sS --max-time 30 --retry 3 -o "$body" -w '%{http_code}' "$index/$(index_path "$crate")")"; then
    rm -f "$body"
    echo "::error::reading the index entry of $crate failed" >&2
    return 1
  fi
  case "$code" in
    200)
      if ! jq -r --arg v "$version" 'select(.vers == $v).cksum' "$body"; then
        rm -f "$body"
        echo "::error::the index entry of $crate does not parse" >&2
        return 1
      fi
      ;;
    404) ;;
    *)
      rm -f "$body"
      echo "::error::the index answered $code for $crate" >&2
      return 1
      ;;
  esac
  rm -f "$body"
}

check() {
  local packages=() crate local_sum remote_sum
  for crate in "${CRATES[@]}"; do packages+=(-p "$crate"); done
  "$cargo" package --no-verify --locked "${packages[@]}"
  : >"$plan"
  for crate in "${CRATES[@]}"; do
    local_sum="$(sha256 "${CARGO_TARGET_DIR:-target}/package/$crate-$version.crate")"
    remote_sum="$(published_cksum "$crate")"
    if [[ -z "$remote_sum" ]]; then
      echo "$crate $version is not on crates.io; it publishes."
      echo "$crate" >>"$plan"
    elif [[ "$remote_sum" == "$local_sum" ]]; then
      echo "::notice::$crate $version is on crates.io with this checkout's bytes; skipping it."
    else
      echo "::error::$crate $version is on crates.io as $remote_sum, but this checkout packages $local_sum." >&2
      return 1
    fi
  done
}

publish() {
  : "${CARGO_REGISTRY_TOKEN:?CARGO_REGISTRY_TOKEN must be set}"
  local crate
  while read -r crate; do
    echo "Publishing $crate $version"
    "$cargo" publish --no-verify --locked -p "$crate"
  done <"$plan"
  echo "OK: all publishable crates are on crates.io at $version."
}

case "$mode" in
  check) check ;;
  publish) publish ;;
  *) echo "$usage" >&2; exit 2 ;;
esac
