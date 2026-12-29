#!/usr/bin/env bash
# Run cargo with the given arguments and repeat compiler errors as a workflow
# annotation: job logs need a login, annotations do not.
set -uo pipefail
log="$(mktemp)"
cargo "$@" 2>&1 | tee "$log"
status=$?
if [ "$status" != 0 ]; then
  detail="$(grep -E -A14 '^error' "$log" | head -c 7000 || true)"
  detail="${detail//'%'/'%25'}"
  detail="${detail//$'\r'/}"
  echo "::error title=Build errors::${detail//$'\n'/'%0A'}"
fi
exit "$status"
