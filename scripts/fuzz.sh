#!/bin/bash
# Run every Fuzz* target in the module for a fixed time each.
# usage: scripts/fuzz.sh [seconds] [package-pattern]
set -euo pipefail

secs="${1:-15}"
pattern="${2:-./internal/...}"
go="${GO:-go}"

fail=0
for pkg in $("${go}" list "${pattern}"); do
  targets="$("${go}" test "${pkg}" -run '^$' -list '^Fuzz' 2>/dev/null | grep '^Fuzz' || true)"
  [[ -z "${targets}" ]] && continue
  for fz in ${targets}; do
    printf '%-32s %-30s ' "${pkg#pi-fortress/}" "${fz}"
    # A new input is shrunk for up to 60 s by default, with no execs meanwhile.
    # In a short run that is most of the time. 5000 calls is enough.
    if out="$("${go}" test "${pkg}" -run '^$' -fuzz "^${fz}\$" -fuzztime "${secs}s" -fuzzminimizetime 5000x 2>&1)"; then
      # A target that calls f.Skip passes without a fuzz run, and prints no
      # progress line. Flag unexpected skips as failures so a broken seed or
      # fixture never silently skips a target.
      line="$(echo "${out}" | grep -E '^fuzz: elapsed' | tail -1 | sed -E 's/.*execs: ([0-9]+).*new interesting: [0-9]+ \(total: ([0-9]+)\).*/execs=\1 corpus=\2/' || true)"
      if [[ -n "${line}" ]]; then
        echo "${line}"
      elif [[ "${fz}" == "FuzzDiffRequestStrict" ]]; then
        echo "skipped (intentional)"
      else
        echo "FAIL (unexpected skip)"
        echo "${out}" | sed 's/^/    /'
        fail=1
      fi
    else
      echo "FAIL"
      # All except the progress lines. Never let this pipeline decide the
      # fate of the script. A worker killed for memory prints no panic, no
      # stack and no assertion. So the old grep for those matched nothing and
      # exited 1. Under pipefail and set -e, that stopped the suite here,
      # before `fail=1`. It silently skipped each remaining target, but still
      # exited 1 like an ordinary failure.
      echo "${out}" | grep -vE '^fuzz: (elapsed|minimizing)' | sed 's/^/    /' || true
      fail=1
    fi
  done
done
exit "${fail}"
