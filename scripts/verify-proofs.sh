#!/usr/bin/env bash
# Machine-checks crates/policy with Verus. Needs `verus` on PATH and
# VERUS_Z3_PATH pointing at Z3 4.16.0 (see docs/PROOFS.md for installing both).
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(verus crates/policy/src/lib.rs --crate-type=lib --triggers-mode silent 2>&1) || { echo "$out"; exit 1; }
echo "$out" | grep "verification results"
echo "$out" | grep -q ", 0 errors" || { echo "$out"; exit 1; }

# Mutation check: each of these deliberate bugs must make verification fail,
# which shows the specification actually constrains the code.
mutations=(
  's/if \*member == step.author {/if false \&\& *member == step.author {/'
  's/            if !check_exactly_members(recipients, \&members) {/            if false \&\& !check_exactly_members(recipients, \&members) {/'
  's/            if !is_writer_role(author_role) {/            if false {/'
  's/if is_owner_role(current) \&\& !is_owner_role(\*role) \&\& !other_owner(\&s.members, m) {/if false {/'
  's/        if !is_owner_role(s.members\[a\].role) {/        if false {/'
  's/    if find(\&s.members, new).is_some() {/    if false {/'
  's/    if !successor {/    if false {/'
  's/    } else if recovered {/    } else if false {/'
)
tmp=$(mktemp -d)
for m in "${mutations[@]}"; do
  sed "$m" crates/policy/src/lib.rs > "$tmp/lib.rs"
  if cmp -s crates/policy/src/lib.rs "$tmp/lib.rs"; then echo "mutation did not apply: $m"; exit 1; fi
  if verus "$tmp/lib.rs" --crate-type=lib --triggers-mode silent >/dev/null 2>&1; then
    echo "mutation was NOT caught by the proofs: $m"; exit 1
  fi
done
rm -rf "$tmp"
echo "all mutations caught"
