#!/bin/sh
# Run tests/hermes_runtime_check.py through the real Hermes host: every part x isolation off/host,
# each in a fresh temporary HERMES_HOME (never a real one). Usage: sh tests/run_native_checks.sh [outdir]
# Exit 0 only when all 8 runs exit 0, print no FAIL, and pass exactly the expected number of checks
# for their part (a partial run fails). Logs go to <outdir> when given, else to a new temp dir.
set -u
cd "$(dirname "$0")/.." || exit 2
OUT=${1:-}
[ -n "$OUT" ] || OUT=$(mktemp -d -t axiomlogs)
mkdir -p "$OUT" || exit 2
HEAD_SHA=$(git rev-parse HEAD 2>/dev/null || echo unknown)
DIRTY=$(git status --porcelain --untracked-files=no 2>/dev/null | wc -l | tr -d ' ')
expected() {   # checks per part; update together with tests/hermes_runtime_check.py
  case "$1" in
    owner) echo 34 ;;
    worker) echo 10 ;;
    contention) echo 15 ;;
    *) echo 0 ;;
  esac
}
fail=0
runs=0
for spec in owner:enforce worker:enforce contention:enforce contention:log; do
  part=${spec%%:*}; mode=${spec#*:}
  for iso in off host; do
    home=$(mktemp -d -t axiomtmp)
    log="$OUT/native-$part-$mode-$iso.txt"
    {
      echo "== part=$part mode=$mode isolation=$iso home=$home candidate=$HEAD_SHA dirty_files=$DIRTY"
      env -u HERMES_KANBAN_TASK -u HERMES_KANBAN_WORKSPACE -u HERMES_KANBAN_DB \
        HERMES_HOME="$home" AXIOM_CHECK_ISOLATION="$iso" AXIOM_CHECK_PART="$part" AXIOM_CHECK_MODE="$mode" AXIOM_CHECK_STAGE=setup \
        python3 tests/hermes_runtime_check.py &&
      echo "exec(open('tests/hermes_runtime_check.py').read())" |
        env -u HERMES_KANBAN_TASK -u HERMES_KANBAN_WORKSPACE -u HERMES_KANBAN_DB \
        HERMES_HOME="$home" AXIOM_CHECK_ISOLATION="$iso" AXIOM_CHECK_PART="$part" hermes --run-module code
      echo "exit=$?"
    } > "$log" 2>&1
    runs=$((runs + 1))
    want=$(expected "$part")
    passes=$(grep -c '^PASS ' "$log")
    grep -E '^(PASS|FAIL|exit=)' "$log" | sed "s/^/[$part\/$mode\/$iso] /"
    verdict=ok
    grep -q '^exit=0$' "$log" || verdict="nonzero exit"
    grep -q '^FAIL' "$log" && verdict="FAIL lines"
    grep -q "^$want/$want passed$" "$log" || verdict="summary is not $want/$want passed"
    [ "$passes" -eq "$want" ] || verdict="$passes PASS lines, expected $want"
    echo "[$part/$mode/$iso] run verdict: $verdict" | tee -a "$log"
    [ "$verdict" = ok ] || fail=1
    rm -rf "$home"
  done
done
[ "$runs" -eq 8 ] || fail=1
echo "native runs: $runs, candidate: $HEAD_SHA, logs: $OUT, result: $([ "$fail" = 0 ] && echo PASS || echo FAIL)"
exit $fail
