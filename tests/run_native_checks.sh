#!/bin/sh
# Run tests/hermes_runtime_check.py through the real Hermes host: every part x isolation off/host,
# each in a fresh temporary HERMES_HOME (never a real one). Usage: sh tests/run_native_checks.sh [outdir]
set -u
cd "$(dirname "$0")/.." || exit 2
OUT=${1:-}
fail=0
for spec in owner:enforce worker:enforce contention:enforce contention:log; do
  part=${spec%%:*}; mode=${spec#*:}
  for iso in off host; do
    home=$(mktemp -d -t axiomtmp)
    log=/dev/stdout
    [ -n "$OUT" ] && log="$OUT/native-$part-$mode-$iso.txt"
    {
      echo "== part=$part mode=$mode isolation=$iso home=$home"
      env -u HERMES_KANBAN_TASK -u HERMES_KANBAN_WORKSPACE -u HERMES_KANBAN_DB \
        HERMES_HOME="$home" AXIOM_CHECK_ISOLATION="$iso" AXIOM_CHECK_PART="$part" AXIOM_CHECK_MODE="$mode" AXIOM_CHECK_STAGE=setup \
        python3 tests/hermes_runtime_check.py &&
      echo "exec(open('tests/hermes_runtime_check.py').read())" |
        env -u HERMES_KANBAN_TASK -u HERMES_KANBAN_WORKSPACE -u HERMES_KANBAN_DB \
        HERMES_HOME="$home" AXIOM_CHECK_ISOLATION="$iso" AXIOM_CHECK_PART="$part" hermes --run-module code
      echo "exit=$?"
    } > "$log" 2>&1
    if [ -n "$OUT" ]; then
      grep -E '^(PASS|FAIL|exit=)' "$log" | sed "s/^/[$part\/$mode\/$iso] /"
      grep -q '^FAIL' "$log" && fail=1
      grep -q '^PASS' "$log" || fail=1
    fi
    rm -rf "$home"
  done
done
exit $fail
