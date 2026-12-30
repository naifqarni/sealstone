#!/usr/bin/env bash
# Machine-checks crates/witness-rules with Verus (the witness's decision
# rule and its no-fork theorem). Needs `verus` on PATH and VERUS_Z3_PATH
# pointing at Z3 4.16.0 (see docs/PROOFS.md).
set -euo pipefail
cd "$(dirname "$0")/.."
src=crates/witness-rules/src/lib.rs
out=$(verus "$src" --crate-type=lib --triggers-mode silent 2>&1) || { echo "$out"; exit 1; }
echo "$out" | grep "verification results"
echo "$out" | grep -q ", 0 errors" || { echo "$out"; exit 1; }

# Mutation check: each deliberate bug must make verification fail.
mutations=(
  # The specification cosigns without a valid consistency proof: the
  # no-fork theorem must break.
  's/            Some(h) => if !req.proof_verifies {/            Some(h) => if false {/'
  # The code skips the 409 old-size check.
  's/    if req.old_size != cur {/    if false {/'
  # The code accepts a proof when nothing was cosigned before.
  's/            if req.has_proof {/            if false {/'
  # The code skips the consistency proof.
  's/            if !req.proof_verifies {/            if false {/'
  # Timestamps may go backwards.
  's/                let ts = if now >= h.timestamp { now } else { h.timestamp };/                let ts = now;/'
  # The code signs future timestamps after the clock went back.
  's/    if now > u64::MAX - MAX_CLOCK_SKEW_SECS || last_ts > now + MAX_CLOCK_SKEW_SECS {/    if false {/'
  # The code skips the audit result.
  's/            } else if !req.audit_ok {/            } else if false {/'
  # The code lets an old size beyond the new size through.
  's/    if req.old_size > req.size {/    if false {/'
)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for m in "${mutations[@]}"; do
  sed "$m" "$src" > "$tmp/lib.rs"
  if cmp -s "$src" "$tmp/lib.rs"; then echo "mutation did not apply: $m"; exit 1; fi
  # Caught means the mutant still compiles and Verus reports at least one
  # failed proof; a compile error or crash proves nothing.
  mout=$(verus "$tmp/lib.rs" --crate-type=lib --triggers-mode silent 2>&1 || true)
  if ! echo "$mout" | grep -Eq "^verification results:: [0-9]+ verified, [1-9][0-9]* errors?"; then
    echo "mutation was NOT caught by the proofs (or did not compile): $m"; echo "$mout" | tail -20; exit 1
  fi
done
echo "all ${#mutations[@]} mutations caught"
