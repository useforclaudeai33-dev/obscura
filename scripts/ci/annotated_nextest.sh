#!/usr/bin/env bash
# Run cargo-nextest with the given arguments and repeat the outcome as workflow
# annotations: job logs need a login, annotations do not.
set -uo pipefail
log="$(mktemp)"
cargo nextest run --no-fail-fast "$@" 2>&1 | tee "$log"
status=$?
escape() {
  local text="${1//'%'/'%25'}"
  text="${text//$'\r'/}"
  printf '%s' "${text//$'\n'/'%0A'}"
}
if [ "$status" != 0 ]; then
  failed="$(grep -E '^ +(FAIL|SIGABRT|SIGSEGV|TIMEOUT|ABORT) ' "$log" | sort -u | head -c 3500 || true)"
  detail="$(grep -E -A12 '^error|panicked at|std(out|err) ─|# Fatal|# Check' "$log" | head -c 7000 || true)"
  echo "::error title=Failed tests::$(escape "$failed")"
  echo "::error title=Failure detail::$(escape "$detail")"
fi
echo "::notice title=Tests::$(escape "$(grep -E '^ +Summary' "$log" || true)")"
exit "$status"
