#!/usr/bin/env bash
#
# mayhem/test.sh: runs nng's own acutest unit tests (built by build.sh) and a known-answer probe, and
# reports CTRF. Counts come from each test binary's own output, and the probe's printed values are
# compared with literals, so a program that just exits 0 fails.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

B="$SRC/build.test"
passed=0; failed=0; skipped=0

# test binary : minimum number of passing cases it must report
SUITES="
src/core/url_test:5
src/core/message_test:3
src/core/sockaddr_test:3
src/core/args_test:3
src/core/errors_test:1
src/supplemental/websocket/sha1_test:1
src/supplemental/websocket/base64_test:3
src/supplemental/http/http_client_test:5
src/supplemental/http/http_server_test:5
src/supplemental/tls/openssl/openssl_test:3
src/supplemental/tls/tls_test:5
"
for entry in $SUITES; do
  t="${entry%%:*}"; min="${entry##*:}"
  if [ ! -x "$B/$t" ]; then echo "missing test binary $B/$t (build.sh bug)" >&2; failed=$((failed+1)); continue; fi
  out="$(cd "$B/$(dirname "$t")" && timeout 600 "./$(basename "$t")" 2>&1)"; rc=$?
  p=$(printf '%s\n' "$out" | grep -c '\[ OK \]')
  f=$(printf '%s\n' "$out" | grep -c '\[ FAILED \]')
  s=$(printf '%s\n' "$out" | grep -c '\[ SKIPPED \]')
  echo "$t: rc=$rc ok=$p failed=$f skipped=$s (need >= $min ok)"
  passed=$((passed+p)); skipped=$((skipped+s)); failed=$((failed+f))
  if [ "$rc" -ne 0 ] && [ "$f" -eq 0 ]; then failed=$((failed+1)); fi
  if [ "$p" -lt "$min" ]; then failed=$((failed+1)); fi
  if ! printf '%s\n' "$out" | grep -q 'SUCCESS: No unit tests have failed'; then failed=$((failed+1)); fi
done

# Known answers through the public API, via a dynamically linked probe.
expected='scheme=http
userinfo=user:pw
host=example.com
port=8080
path=/a/b%20c
query=x=1&y=2
fragment=frag
host6=::1
port6=5555
bad_url_rejected=yes
msg=ello wor/8
pair=0:ping-7'
actual="$("$B/kat_probe" 2>&1)"
if [ "$actual" == "$expected" ]; then
  passed=$((passed+1))
else
  failed=$((failed+1))
  echo "KAT probe mismatch:" >&2
  diff <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") >&2
fi

emit_ctrf "nng-acutest" "$passed" "$failed" "$skipped"
