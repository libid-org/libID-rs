#!/usr/bin/env bash
# Tests publish-crates.sh against a local sparse index and a stub cargo.
#
#   publish-crates-test.sh
#
# The index is a folder served over HTTP on 127.0.0.1, so a crate with no
# entry answers 404 as crates.io does. The stub cargo writes a fixed .crate per
# crate for `package` and logs every `publish`. Cases:
#   - absent: a crate that 404s and one listing only other versions publish,
#     with --no-verify --locked, in dependency order;
#   - equal: a version whose `cksum` is the local .crate's sha256 is skipped;
#   - different: any other `cksum` is refused, naming the crate and both hashes;
#   - index error: an entry that does not parse, and an index that does not
#     answer, are refused.
# Needs bash, curl, jq and python3.
set -euo pipefail

script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/publish-crates.sh"
work="$(mktemp -d)"
server=""
cleanup() {
  if [[ -n "$server" ]]; then kill "$server"; fi
  rm -rf "$work"
}
trap cleanup EXIT

version=0.10.0
fail() { echo "FAIL: $*" >&2; exit 1; }

# The stub: `package` writes "<crate> bytes" as each named crate's .crate;
# `publish` appends its arguments to publish.log.
mkdir -p "$work/bin"
cat >"$work/bin/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  package)
    mkdir -p "$CARGO_TARGET_DIR/package"
    while [[ $# -gt 0 ]]; do
      if [[ "$1" == -p ]]; then
        printf '%s bytes\n' "$2" >"$CARGO_TARGET_DIR/package/$2-$STUB_VERSION.crate"
        shift
      fi
      shift
    done
    ;;
  publish) echo "$*" >>"$STUB_LOG" ;;
  *) echo "stub cargo: unexpected $1" >&2; exit 2 ;;
esac
EOF
chmod +x "$work/bin/cargo"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | cut -d' ' -f1
  else
    shasum -a 256 | cut -d' ' -f1
  fi
}
local_sum() { printf '%s bytes\n' "$1" | sha256; }

# Writes one index line for <crate> <vers> <cksum>.
entry() {
  local dir="$work/index/${1:0:2}/${1:2:2}"
  mkdir -p "$dir"
  jq -cn --arg name "$1" --arg vers "$2" --arg cksum "$3" \
    '{name: $name, vers: $vers, cksum: $cksum, deps: [], features: {}, yanked: false}' >>"$dir/$1"
}

# The server prints its port on its first line; reading that line waits for it.
mkdir -p "$work/index"
exec 3< <(exec python3 -u -c '
import http.server, functools, sys
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=sys.argv[1])
handler.func.log_message = lambda *args: None
server = http.server.HTTPServer(("127.0.0.1", 0), handler)
print(server.server_address[1])
server.serve_forever()
' "$work/index")
server=$!
read -r port <&3

run() {
  rm -rf "$work/target" "$work/publish.log" "$work/plan"
  touch "$work/publish.log"
  CARGO_BIN="$work/bin/cargo" CARGO_TARGET_DIR="$work/target" STUB_VERSION="$version" \
    STUB_LOG="$work/publish.log" CRATES_INDEX_URL="$1" CARGO_REGISTRY_TOKEN=test \
    bash -c '"$0" check "$1" "$2" && "$0" publish "$1" "$2"' "$script" "$version" "$work/plan"
}

# Absent: crypto has no entry (404); transcript, ceremony and signer list only
# 0.9.1.
for crate in libid-transcript libid-ceremony libid-signer; do entry "$crate" 0.9.1 "$(local_sum old)"; done
run "http://127.0.0.1:$port" >/dev/null || fail "absent: the run failed"
expected="publish --no-verify --locked -p libid-crypto
publish --no-verify --locked -p libid-transcript
publish --no-verify --locked -p libid-ceremony
publish --no-verify --locked -p libid-signer
publish --no-verify --locked -p libid-limits"
[[ "$(cat "$work/publish.log")" == "$expected" ]] || fail "absent: published $(cat "$work/publish.log")"
echo "ok: absent versions publish with --no-verify --locked in dependency order"

# Equal: crypto and transcript are on the index with these bytes.
entry libid-crypto "$version" "$(local_sum libid-crypto)"
entry libid-transcript "$version" "$(local_sum libid-transcript)"
run "http://127.0.0.1:$port" >/dev/null || fail "equal: the run failed"
expected="publish --no-verify --locked -p libid-ceremony
publish --no-verify --locked -p libid-signer
publish --no-verify --locked -p libid-limits"
[[ "$(cat "$work/publish.log")" == "$expected" ]] || fail "equal: published $(cat "$work/publish.log")"
echo "ok: a version on the index with the same bytes is skipped"

# Different: ceremony is on the index with other bytes.
other="$(local_sum other)"
entry libid-ceremony "$version" "$other"
if run "http://127.0.0.1:$port" >"$work/out" 2>&1; then fail "different: the run passed"; fi
grep -qF "libid-ceremony $version is on crates.io as $other, but this checkout packages $(local_sum libid-ceremony)" "$work/out" \
  || fail "different: no refusal naming the crate and both hashes: $(cat "$work/out")"
[[ ! -s "$work/publish.log" ]] || fail "different: published $(cat "$work/publish.log")"
echo "ok: a version on the index with other bytes is refused before any publish"

# Index error: signer's entry is not JSON.
cp "$work/index/li/bi/libid-signer" "$work/signer.keep"
echo "<html>not an index</html>" >"$work/index/li/bi/libid-signer"
entry libid-ceremony "$version" "$(local_sum libid-ceremony)"
sed -i.bak "/$other/d" "$work/index/li/bi/libid-ceremony"
if run "http://127.0.0.1:$port" >"$work/out" 2>&1; then fail "unparseable entry: the run passed"; fi
grep -qF "the index entry of libid-signer does not parse" "$work/out" || fail "unparseable entry: $(cat "$work/out")"
[[ ! -s "$work/publish.log" ]] || fail "unparseable entry: published $(cat "$work/publish.log")"
cp "$work/signer.keep" "$work/index/li/bi/libid-signer"
echo "ok: an index entry that does not parse is refused before any publish"

# Index error: nothing listens on the port the server held once it stops.
kill "$server"
wait "$server" 2>/dev/null || true
server=""
if run "http://127.0.0.1:$port" >"$work/out" 2>&1; then fail "index error: the run passed"; fi
grep -qF "reading the index entry of libid-crypto failed" "$work/out" || fail "index error: $(cat "$work/out")"
[[ ! -s "$work/publish.log" ]] || fail "index error: published $(cat "$work/publish.log")"
echo "ok: an index that does not answer is refused before any publish"
