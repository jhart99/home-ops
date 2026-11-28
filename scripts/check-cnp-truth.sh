#!/usr/bin/env sh
# Tripwire: fail when a CiliumNetworkPolicy file's comments contradict its fields.
#   stale-audit   = comment claims audit posture but no enableDefaultDeny field exists
#   stale-enforce = comment claims ENFORCED but enableDefaultDeny is set to false
# Lines that mention 'stale' (history notes like "the old header was stale") are
# exempt. Exit 0 = clean, 1 = drift found. Shell-only, no jq.
set -u
fail=0
files=$( { git ls-files '*networkpolicies.yaml' '*networkpolicies.yml' '*default-deny*.yaml' 2>/dev/null; \
           find . -name '*networkpolicies*.yaml' -o -name 'default-deny*.yaml' 2>/dev/null; } | sort -u )
for f in $files; do
  [ -f "$f" ] || continue
  audit=$(grep -nE 'AUDIT MODE|default-allow|enableDefaultDeny to false' "$f" | grep -vi stale || true)
  if [ -n "$audit" ] && ! grep -q 'enableDefaultDeny' "$f"; then
    echo "STALE-AUDIT $f: claims audit posture, no enableDefaultDeny field"; fail=1
  fi
  if grep -q 'ENFORCED default-deny' "$f" && grep -A2 'enableDefaultDeny' "$f" | grep -q 'false'; then
    echo "STALE-ENFORCE $f: claims ENFORCED but enableDefaultDeny is false"; fail=1
  fi
done
[ "$fail" -eq 0 ] && echo "check-cnp-truth: OK"
exit $fail
