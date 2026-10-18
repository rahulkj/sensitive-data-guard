#!/usr/bin/env bash
# test-repo-scan.sh - tests for the git-facing modes of sdg-scan.
#
#   ./tests/test-repo-scan.sh
#
# Separate from test-engine.sh because this one needs a git repository and a real object
# store. It covers the whole-repo (--repo) scan and its interaction with git: every blob
# ever committed, secrets in files that were deleted, secrets only reachable from the
# reflog, dedup across revisions, commit attribution, and clean-repo behaviour.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"
SCAN="$ROOT/hooks/sdg-scan"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/sdg-repotest.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0
failed_names=()

ok() { pass=$((pass + 1)); printf '  ok   %s\n' "$1"; }
no() { fail=$((fail + 1)); failed_names+=("$1"); printf '  FAIL %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }

# new_repo NAME - a fresh repo with the guard's own hooks disabled (we drive sdg-scan
# directly), so the fixture history can contain exactly what a test needs it to.
new_repo() {
  local name="$1"
  rm -rf "$TMP/$name"
  mkdir -p "$TMP/$name"
  git init -q -b main "$TMP/$name" >/dev/null 2>&1
  git -C "$TMP/$name" config user.email t@example.com
  git -C "$TMP/$name" config user.name Tester
  git -C "$TMP/$name" config core.hooksPath /dev/null
  printf '%s\n' "$TMP/$name"
}

# The scan has to run *inside* the repo under test: it is a git-facing command and takes
# its scope from the working tree it is invoked in.
run_scan() {   # run_scan REPO [args...] -> output on stdout, exit code in $?
  local repo="$1"; shift
  ( cd "$repo" && SDG_DIR="$ROOT/hooks" "$SCAN" "$@" ) > "$TMP/scan.out" 2>&1
  local rc=$?
  cat "$TMP/scan.out"
  return $rc
}

# Fixture credentials are assembled from fragments: a test suite that commits literal
# tokens gets its own repo blocked by GitHub push protection (it rejected a sk_live_
# literal in this very project), and any scanner over this repo flags them again.
ghp() { printf 'ghp_%s' "$1"; }

echo "== a clean repo is clean"
R="$(new_repo clean)"
printf 'hello\nworld\n' > "$R/a.txt"
git -C "$R" add -A && git -C "$R" commit -q -m init
out="$(run_scan "$R" --repo)"; rc=$?
if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q 'clean - no findings'; then ok "clean repo exits 0"
else no "clean repo exits 0" "rc=$rc out=$(printf '%s' "$out" | head -3)"; fi

echo "== a secret in the tip is found"
R="$(new_repo tip)"
github_pat() { printf 'ghp_%s' 'TipSecretValue1234567890abcd'; }
printf 'TOKEN = "%s"\n' "$(github_pat)" > "$R/creds.py"
git -C "$R" add -A && git -C "$R" commit -q -m "add creds"
out="$(run_scan "$R" --repo)"; rc=$?
if [ "$rc" -eq 1 ] && printf '%s' "$out" | grep -q 'creds.py'; then ok "secret in tip found"
else no "secret in tip found" "rc=$rc"; fi

echo "== a secret in a file that was DELETED is still found"
R="$(new_repo deleted)"
printf 'ok\n' > "$R/keep.txt"
git -C "$R" add -A && git -C "$R" commit -q -m init
db_url() { printf 'postgres://svc:%s@%s' 'hunter2hunter2' 'old-db.internal/app'; }
printf 'DB = "%s"\n' "$(db_url)" > "$R/gone.py"
git -C "$R" add -A && git -C "$R" commit -q -m "add then remove"
git -C "$R" rm -q gone.py && git -C "$R" commit -q -m "delete it"
out="$(run_scan "$R" --repo)"; rc=$?
if [ "$rc" -eq 1 ] && printf '%s' "$out" | grep -q 'gone.py'; then ok "secret in deleted file found"
else no "secret in deleted file found" "rc=$rc out=$(printf '%s' "$out" | head -4)"; fi
# The file is genuinely gone from the working tree, so this finding can only have come
# from the object store - which is the whole point of the mode.
if [ ! -e "$R/gone.py" ] && ! git -C "$R" ls-files --error-unmatch gone.py >/dev/null 2>&1; then
  ok "  ...and the file exists only in history"
else no "  ...and the file exists only in history"; fi

echo "== commit attribution names the commits to rewrite"
R="$(new_repo attributed)"
printf 'X = 1\n' > "$R/f.txt"
git -C "$R" add -A && git -C "$R" commit -q -m init
github_pat() { printf 'ghp_%s' 'AttributedSecret1234567890'; }
printf 'SECRET = "%s"\n' "$(github_pat)" >> "$R/f.txt"
git -C "$R" add -A && git -C "$R" commit -q -m "add the secret"
BAD="$(git -C "$R" rev-parse --short HEAD)"
out="$(run_scan "$R" --repo)"
if printf '%s' "$out" | grep -q "$BAD"; then ok "report names the containing commit ($BAD)"
else no "report names the containing commit" "expected $BAD in: $(printf '%s' "$out" | head -8)"; fi

echo "== one secret across many revisions is one finding, counted"
R="$(new_repo revisions)"
for i in 1 2 3 4 5 6 7 8; do
  github_pat() { printf 'ghp_%s' 'PersistedAcrossRevisions123456'; }
  printf 'V = %s\nTOKEN = "%s"\n' "$i" "$(github_pat)" > "$R/cfg.py"
  git -C "$R" add -A && git -C "$R" commit -q -m "rev $i"
done
out="$(run_scan "$R" --repo)"
n="$(printf '%s' "$out" | grep -c 'credential-assignment' || true)"
if printf '%s' "$out" | grep -q '(8 versions)'; then ok "deduped with an 8-version count"
else no "deduped with an 8-version count" "out=$(printf '%s' "$out" | head -10)"; fi
if printf '%s' "$out" | grep -q 'finding(s) across 1 file'; then ok "reported as a single file"
else no "reported as a single file"; fi

echo "== reflog: a secret that was reset away is still recoverable"
R="$(new_repo reflog)"
printf 'clean\n' > "$R/ok.txt"
git -C "$R" add -A && git -C "$R" commit -q -m init
github_pat() { printf 'ghp_%s' 'ForgottenAfterReset1234567890'; }
printf 'TOKEN = "%s"\n' "$(github_pat)" > "$R/bad.txt"
git -C "$R" add -A && git -C "$R" commit -q -m "oops"
git -C "$R" reset -q --hard HEAD~1
rm -f "$R/bad.txt"
git -C "$R" commit -q --allow-empty -m unwind
out="$(run_scan "$R" --repo --quiet)"; rc=$?
if [ "$rc" -eq 0 ]; then ok "unreachable secret ignored by default (refs only)"
else no "unreachable secret ignored by default" "rc=$rc"; fi
out="$(run_scan "$R" --repo --reflog)"
if printf '%s' "$out" | grep -q 'bad.txt'; then ok "--reflog finds the unreachable secret"
else no "--reflog finds the unreachable secret" "$(printf '%s' "$out" | head -6)"; fi

echo "== --tsv emits a stable nine-column record"
R="$(new_repo tsv)"
github_pat() { printf 'ghp_%s' 'TsvModeValue1234567890abc'; }
printf 'TOKEN = "%s"\n' "$(github_pat)" > "$R/t.txt"
git -C "$R" add -A && git -C "$R" commit -q -m t
out="$(cd "$R" && SDG_DIR="$ROOT/hooks" "$SCAN" --repo --tsv 2>/dev/null)"
cols="$(printf '%s' "$out" | head -1 | awk -F'\t' '{print NF}')"
if [ "$cols" = "9" ]; then ok "tsv rows have 9 columns"
else no "tsv rows have 9 columns" "got $cols: $(printf '%s' "$out" | head -1)"; fi
if printf '%s' "$out" | grep -q "$(github_pat)"; then
  no "tsv never contains the raw value" "$(printf '%s' "$out" | head -1)"
else ok "tsv never contains the raw value"; fi

echo "== binary content, and credential-bearing filenames"
R="$(new_repo binary)"
printf 'PK\003\004\000\000binaryjunk' > "$R/artifact.bin"
git -C "$R" add -A && git -C "$R" commit -q -m bin
out="$(run_scan "$R" --repo --quiet)"; rc=$?
# An ordinary binary is not a finding - images and archives would otherwise drown the
# report. A credential-bearing *filename* is, whether or not the content is readable.
if [ "$rc" -eq 0 ]; then ok "ordinary binary file is not a finding"
else no "ordinary binary file is not a finding" "$(printf '%s' "$out" | head -6)"; fi
printf 'plain\n' > "$R/id_rsa"
git -C "$R" add -A && git -C "$R" commit -q -m key
out="$(run_scan "$R" --repo)"
if printf '%s' "$out" | grep -q 'id_rsa'; then ok "credential filename reported even as text"
else no "credential filename reported even as text" "$(printf '%s' "$out" | head -6)"; fi
printf 'binary' > "$R/store.p12"
git -C "$R" add -A && git -C "$R" commit -q -m p12
out="$(run_scan "$R" --repo)"
if printf '%s' "$out" | grep -q 'store.p12'; then ok "binary .p12 reported by name alone"
else no "binary .p12 reported by name alone" "$(printf '%s' "$out" | head -6)"; fi

echo "== cleanup guidance appears for history findings"
R="$(new_repo guidance)"
github_pat() { printf 'ghp_%s' 'GuidanceCheck1234567890abcd'; }
printf 'TOKEN = "%s"\n' "$(github_pat)" > "$R/g.txt"
git -C "$R" add -A && git -C "$R" commit -q -m g
out="$(run_scan "$R" --repo)"
if printf '%s' "$out" | grep -q 'Rotate/revoke'; then ok "history guidance shown"
else no "history guidance shown"; fi

echo ""
echo "passed: $pass   failed: $fail"
if [ "$fail" -gt 0 ]; then
  printf 'failing cases:\n'
  printf '  - %s\n' "${failed_names[@]}"
  exit 1
fi
exit 0
