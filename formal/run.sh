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
exit $fail
