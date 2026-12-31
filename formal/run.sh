#!/usr/bin/env bash
# Runs every Tamarin lemma in formal/, one at a time (each needs up to ~6 GB).
# Needs tamarin-prover 1.10 and Maude 3.5 on PATH. Usage: formal/run.sh [seconds per lemma]
set -u
cd "$(dirname "$0")"
export LANG=C.UTF-8 LC_ALL=C.UTF-8
t=${1:-600}
fail=0
run() { # file lemma [flags]
  f=$1; l=$2; shift 2
  out=$(timeout "$t" tamarin-prover --derivcheck-timeout=0 --prove="$l" "$@" "$f" 2>&1 | grep -E "^  $l .*(verified|falsified|incomplete)")
  echo "${f} ${*:-} ${out:-  $l: timed out or crashed}"
  case "$out" in *verified*) ;; *) fail=1 ;; esac
}
for q in Q2 Q3; do
  for l in $(grep -oP '^lemma \K\w+' witnesses.spthy); do
    if grep -q "^lemma $l" <(sed -n "/#ifdef $( [ $q = Q2 ] && echo Q3 || echo Q2 )/,/#endif/p" witnesses.spthy); then continue; fi
    run witnesses.spthy "$l" -D=$q
  done
done
for f in account_keys.spthy identity_map.spthy spaces.spthy; do
  for l in $(grep -oP '^lemma \K\w+' $f); do run $f "$l"; done
done
# Write freshness (PR 23): three witnesses with quorum 2, and two with quorum 1.
for l in removal_can_be_confirmed stale_write_within_window no_stale_write_after_window one_colluder_reopens_it; do
  run write_freshness.spthy "$l" -D=N3Q2
done
for l in removal_can_be_confirmed stale_write_within_window stale_write_forever_with_small_quorum; do
  run write_freshness.spthy "$l" -D=N2Q1
done
# Plain and auditing witnesses: audit quorum 1, then 2.
for l in true_map_accepted one_auditor_lies_map; do run auditors.spthy "$l" -D=A1; done
for l in true_map_accepted false_map_needs_audit_quorum; do run auditors.spthy "$l" -D=A2; done
# Spaces over any number of epochs. These need the "consecutive" heuristic.
for l in start_unique next_after_start executable knows_only_members key_only_from_wraps epoch_key_secret \
         held_keys_are_epoch_keys files_use_epoch_keys file_needs_key file_secret removed_reads_nothing_new; do
  run spaces_epochs.spthy "$l" --heuristic=C
done
run spaces_epochs.spthy readded_reads_history --heuristic=s
# Without the key commitment check the prover finds a planted key: expected to be falsified.
out=$(timeout "$t" tamarin-prover --derivcheck-timeout=0 --prove=files_use_epoch_keys --heuristic=C -D=NOCOMMIT spaces_epochs.spthy 2>&1 | grep -E "^  files_use_epoch_keys .*(verified|falsified|incomplete)")
echo "spaces_epochs.spthy -D=NOCOMMIT ${out:-  files_use_epoch_keys: timed out or crashed} (expected: falsified)"
case "$out" in *falsified*) ;; *) fail=1 ;; esac
exit $fail
