#!/usr/bin/env bash
# Independent mutation checks of the Verus proofs in crates/policy, written
# by the testing thread (separate from the core thread's own list in
# scripts/verify-proofs.sh). Each line plants one realistic bug. If Verus
# still verifies the mutated file, the specification does not rule that bug
# out, which is a gap in what "proven" means. Needs `verus` on PATH.
set -uo pipefail
cd "$(dirname "$0")/../../.."
src=crates/policy/src/lib.rs
# name|perl substitution applied once (first match)
mutations=(
  "set_role_ignores_requested_role|s/members\.set\(m, Member \{ id: \*member, role: \*role \}\);/members.set(m, Member { id: *member, role: Role::Owner });/"
  "editor_adds_members|s/(Action::AddMember \{ member, role, recipients \} => \{\n\s+if )!is_owner \{/\1false {/"
  "content_at_any_epoch|s/(NotWriter\);\n\s+\}\n\s+if )\*epoch != s\.epoch \{/\1false {/"
  "rekey_without_recipient_check|s/if !check_exactly_members\(recipients, &s\.members\) \{/if false {/"
  "settings_by_editor|s/(Action::Settings \{ epoch \} => \{\n\s+if )!is_owner \{/\1false {/"
  "no_seq_check|s/if step\.seq != s\.next_seq \{/if false {/"
  "remove_skips_epoch_check|s/(None => return Err\(Reject::NoSuchMember\),\n\s+\};\n\s+if s\.epoch == u64::MAX \{\n\s+return Err\(Reject::Overflow\);\n\s+\}\n\s+if )\*new_epoch != s\.epoch \+ 1 \{/\1false {/"
  "skip_empties_members|s/let members = clone_members\(&s\.members\);\n(\s+)Ok\(SpaceState \{ members, epoch: s\.epoch, next_seq: s\.next_seq \+ 1 \}\)/let members = Vec::new();\n\1Ok(SpaceState { members, epoch: s.epoch, next_seq: s.next_seq + 1 })/"
  "genesis_any_seq|s/if step\.seq != 0 \{/if false {/"
  "non_member_acts|s/(let a = match find\(&s\.members, step\.author\) \{\n\s+Some\(a\) => a,\n\s+)None => return Err\(Reject::NotMember\),/\1None => { if s.members.len() == 0 { return Err(Reject::NotMember); } 0 },/"
)
tmp=$(mktemp -d)
fail=0
for entry in "${mutations[@]}"; do
  name=${entry%%|*}; expr=${entry#*|}
  perl -0pe "$expr" "$src" > "$tmp/lib.rs"
  if cmp -s "$src" "$tmp/lib.rs"; then echo "SKIP  $name (mutation did not apply; update the pattern)"; fail=1; continue; fi
  if verus "$tmp/lib.rs" --crate-type=lib --triggers-mode silent >"$tmp/out" 2>&1; then
    echo "GAP   $name: Verus still verifies; the spec does not rule this bug out"; fail=1
  elif grep -qE "verification results:: [0-9]+ verified, [1-9][0-9]* errors" "$tmp/out"; then
    echo "ok    $name caught by the proofs"
  else
    echo "BAD   $name: the mutant did not compile, so this check proves nothing; fix the mutation"; fail=1
    sed -n 1,15p "$tmp/out"
  fi
done
rm -rf "$tmp"
exit $fail
