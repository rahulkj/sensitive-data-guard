# sdglib.sh - shared internals for the sensitive-data-guard git hooks.
#
# Sourced by pre-commit, pre-push, post-commit and prepare-commit-msg. Everything that
# isn't hook-specific lives here: configuration, running the perl detection engine,
# rendering the "which files must be fixed" report, the manual/overwrite prompt, and
# in-place redaction.
#
# Not a standalone script - source it, don't run it.
#
# Deliberately no `set -e`/`set -u` here: this file is sourced into the hooks' own shell,
# and an unbound array expansion in one report path shouldn't be able to take down a
# commit. Every fallible step checks its own status instead.

set -o pipefail

SDG_PREFIX="sensitive-data-guard"

# --- Configuration -----------------------------------------------------------
# Every knob is an environment variable so a repo or a teammate can set them without
# editing the installed hooks.

SDG_DIR="${SDG_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)}"
SDG_SCAN="${SDG_SCAN:-$SDG_DIR/scan.pl}"
SDG_REDACT="${SDG_REDACT:-$SDG_DIR/redact.pl}"
SDG_CUSTOMER_LIST_FILE="${SDG_CUSTOMER_LIST_FILE:-$HOME/.claude/sensitive-data-guard-customers.txt}"
SDG_IGNORE_FILE="${SDG_IGNORE_FILE:-$HOME/.claude/sensitive-data-guard-ignore}"

# Only scan in parallel once the diff is big enough to pay for the extra processes. Below
# this, one process finishes before a second one would have started.
SDG_PARALLEL_MIN_BYTES="${SDG_PARALLEL_MIN_BYTES:-262144}"
SDG_MAX_JOBS="${SDG_MAX_JOBS:-8}"

# Path list handed to the filename pass (one path per line). Hooks set this before scanning.
SDG_PATHS_LIST=""

# --- Bootstrap ---------------------------------------------------------------

# sdg_bail MESSAGE - the tooling isn't usable, so get out of the way rather than silently
# pretending the repo was checked. Failing open (exit 0) is the right call here: a broken
# install shouldn't block every commit on the machine.
sdg_bail() {
  echo "$SDG_PREFIX: $1" >&2
  echo "$SDG_PREFIX: skipping checks. Re-run this repo's install.sh to repair." >&2
  exit 0
}

sdg_require_engine() {
  command -v perl >/dev/null 2>&1 || sdg_bail "perl not found on PATH."
  [ -r "$SDG_SCAN" ] || sdg_bail "detection engine missing at $SDG_SCAN."
  [ -r "$SDG_REDACT" ] || sdg_bail "redaction engine missing at $SDG_REDACT."
}

# sdg_chain_legacy_hook NAME [ARGS...] - a global core.hooksPath means git can't find a
# repo-local hook on its own, so run it explicitly first (the Python pre-commit framework
# installs its hook file directly, for example).
sdg_chain_legacy_hook() {
  local name="$1"; shift
  local repo_git_dir legacy_hook status
  repo_git_dir="$(git rev-parse --git-dir 2>/dev/null)" || return 0
  legacy_hook="$repo_git_dir/hooks/$name"
  if [ -x "$legacy_hook" ]; then
    "$legacy_hook" "$@"
    status=$?
    if [ "$status" -ne 0 ]; then
      exit "$status"
    fi
  fi
  return 0
}

# Case-insensitive alternation of the customer denylist (one name per line; blank lines and
# #-comments ignored), with every regex metacharacter escaped. Exact/substring matching
# only - the semantic read of a customer name in prose is the skill's job, not this one's.
sdg_build_customer_pattern() {
  SDG_CUSTOMER_PATTERN=""
  [ -s "$SDG_CUSTOMER_LIST_FILE" ] || return 0
  SDG_CUSTOMER_PATTERN="$(grep -Ev '^[[:space:]]*(#|$)' "$SDG_CUSTOMER_LIST_FILE" 2>/dev/null \
    | sed -E 's/[][\.^$*+?(){}|\\\/]/\\&/g' \
    | paste -sd '|' - 2>/dev/null)"
  export SDG_CUSTOMER_PATTERN
}

sdg_workdir_new() {
  SDG_WORK="$(mktemp -d "${TMPDIR:-/tmp}/sdg-scan.XXXXXX" 2>/dev/null)" \
    || sdg_bail "could not create a temp directory."
  : > "$SDG_WORK/engine.log"
  trap 'rm -rf "$SDG_WORK"' EXIT INT TERM
}

sdg_workdir_free() {
  [ -n "${SDG_WORK:-}" ] && rm -rf "$SDG_WORK"
  SDG_WORK=""
  trap - EXIT INT TERM
}

sdg_cpu_count() {
  local n
  n="$(getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2)"
  case "$n" in ''|*[!0-9]*) n=2 ;; esac
  [ "$n" -gt "$SDG_MAX_JOBS" ] && n="$SDG_MAX_JOBS"
  [ "$n" -lt 1 ] && n=1
  printf '%s' "$n"
}

# --- Scanning ----------------------------------------------------------------

sdg_progress() {
  local completed="$1" total="$2" label="$3" width=28
  local filled empty bar="" i=0
  total="${total//[[:space:]]/}"
  completed="${completed//[[:space:]]/}"
  case "$total" in ''|*[!0-9]*) return 0 ;; esac
  case "$completed" in ''|*[!0-9]*) completed=0 ;; esac
  [ "$total" -gt 0 ] || return 0
  filled=$(( completed * width / total ))
  [ "$filled" -gt "$width" ] && filled="$width"
  empty=$(( width - filled ))
  while [ "$i" -lt "$filled" ]; do bar="${bar}#"; i=$((i+1)); done
  i=0
  while [ "$i" -lt "$empty" ]; do bar="${bar}-"; i=$((i+1)); done
  printf '\r%s [%s] %d/%d' "$label" "$bar" "$completed" "$total"
}

# sdg_paths_load PATHS_FILE - index the engine's file table (idx <TAB> path) into SDG_PATHS
# so findings can be turned back into file names.
sdg_paths_load() {
  local paths_file="$1" idx path
  SDG_PATHS=()
  while IFS=$'\t' read -r idx path; do
    [ -n "$idx" ] || continue
    SDG_PATHS[idx]="$path"
  done < "$paths_file"
}

# sdg_scan DIFF_FILE PATHS_FILE OUT_TSV
#
# Runs the detection engine over DIFF_FILE (`git diff -U0` output) and writes TSV findings,
# sorted by file and line, to OUT_TSV.
#
# Order of passes matters: content first (which builds the file table), then the filename
# pass over SDG_PATHS_LIST (which adds any file whose diff had no parseable text at all -
# binaries, mode-only changes - and extends the file table), then one sort over the union.
# Large diffs are split into one chunk per core and scanned in parallel; small ones run in
# a single process. Either way the cost is O(diff size) with no per-line process spawns,
# which is what keeps a multi-thousand-file commit well under a second.
sdg_scan() {
  local diff_file="$1" paths_file="$2" out_file="$3"
  local bytes jobs i done_count pid raw="$SDG_WORK/findings.raw"

  # BSD wc pads its output with leading spaces (" 46089224"), so trim before the numeric
  # guard below - otherwise a padded value reads as non-numeric and the parallel path
  # silently never runs on macOS, which is exactly where this runs.
  bytes="$(wc -c < "$diff_file" 2>/dev/null || echo 0)"
  bytes="${bytes//[[:space:]]/}"
  case "$bytes" in ''|*[!0-9]*) bytes=0 ;; esac

  jobs=1
  [ "$bytes" -ge "$SDG_PARALLEL_MIN_BYTES" ] && jobs="$(sdg_cpu_count)"

  if [ "$jobs" -le 1 ]; then
    SDG_PATHS_FILE="$paths_file" perl "$SDG_SCAN" scan < "$diff_file" \
      > "$raw" 2>> "$SDG_WORK/engine.log"
  else
    sdg_progress 0 "$jobs" "$SDG_PREFIX: scanning"
    SDG_WORK_DIR="$SDG_WORK" SDG_PATHS_FILE="$paths_file" \
      perl "$SDG_SCAN" split "$jobs" "$bytes" < "$diff_file" 2>> "$SDG_WORK/engine.log"

    i=1
    local pids=""
    while [ "$i" -le "$jobs" ]; do
      perl "$SDG_SCAN" detect < "$SDG_WORK/chunk.$i" > "$SDG_WORK/out.$i" 2>> "$SDG_WORK/engine.log" &
      pids="$pids $!"
      i=$((i+1))
    done

    # FIFO wait: no busy-poll loop, so a large scan spends no extra processes waiting.
    done_count=0
    for pid in $pids; do
      wait "$pid"
      done_count=$((done_count + 1))
      sdg_progress "$done_count" "$jobs" "$SDG_PREFIX: scanning"
    done
    printf '\n'
    cat "$SDG_WORK"/out.* > "$raw"
  fi

  # Credential-bearing filenames: content scanning cannot see these, because a diff of a
  # .pem/.jks/private-key file usually contains no added text lines at all.
  if [ -n "$SDG_PATHS_LIST" ] && [ -s "$SDG_PATHS_LIST" ]; then
    SDG_PATHS_FILE="$paths_file" perl "$SDG_SCAN" names < "$SDG_PATHS_LIST" \
      >> "$raw" 2>> "$SDG_WORK/engine.log"
  fi

  # Picked up here rather than in sdg_report, so that a run whose only findings were
  # suppressed still says so on the clean path: a suppression you never see is how a stale
  # ignore entry outlives the thing it was written for.
  SDG_SUPPRESSED="$(grep -o 'sdg-suppressed=[0-9]*' "$SDG_WORK/engine.log" 2>/dev/null \
    | tail -1 | cut -d= -f2)"
  case "$SDG_SUPPRESSED" in ''|*[!0-9]*) SDG_SUPPRESSED=0 ;; esac

  LC_ALL=C sort -t "$(printf '\t')" -k1,1n -k2,2n "$raw" > "$out_file"
}

# --- Reporting ---------------------------------------------------------------
# Findings are grouped by file, because the actionable unit of a git leak is "this file",
# not "this line": the report names the exact files to fix, the line numbers in them, and
# how many findings each one has.

SDG_PATHS=()
SDG_FIX_FILES=()
SDG_FIX_LABELS=()
SDG_FIX_TOTALS=()
SDG_FIX_LOCATORS=()
SDG_FINDING_COUNT=0
SDG_FILE_COUNT=0
SDG_SUPPRESSED=0
SDG_REDACTED=()

# Labels that can't be rewritten in place: the value isn't text, or redacting it would
# destroy the thing rather than the secret. secret-file is a filename; ansible-vault is a
# ciphertext whose whole point is that it's encrypted - replacing it with a placeholder
# would leave you with neither a vault nor a secret.
sdg_is_manual_only() {
  case "$1" in
    secret-file|ansible-vault) return 0 ;;
    *) return 1 ;;
  esac
}

# sdg_report PATHS_FILE FINDINGS_TSV [DISPLAY_NAME]
#
# Prints both halves of the report - the per-file findings, then an explicit list of the
# files that must be fixed with their counts, line numbers and categories - and fills
# SDG_FIX_FILES/SDG_FIX_LABELS for sdg_redact. Prints nothing when there are no findings.
#
# DISPLAY_NAME replaces every path in the report, for callers whose "file" isn't really a
# repo path (the commit message, for one).
sdg_report() {
  local paths_file="$1" findings="$2" display="${3:-}"
  local idx line label key masked count commit
  local path cur="" cur_findings=0 cur_path="" cur_total=0 cur_locators="" cur_labels=""
  local locator detail extra max_lines=8 i
  local -a seen_idx=()

  SDG_FIX_FILES=(); SDG_FIX_LABELS=(); SDG_FIX_TOTALS=(); SDG_FIX_LOCATORS=()
  SDG_FINDING_COUNT=0; SDG_FILE_COUNT=0
  sdg_paths_load "$paths_file"

  [ -s "$findings" ] || return 0

  # Cheap first pass over the findings file just to get the counts for the header, so the
  # summary can come first instead of trailing the findings it summarizes.
  while IFS=$'\t' read -r idx line label key masked count commit blob versions; do
    SDG_FINDING_COUNT=$((SDG_FINDING_COUNT + 1))
    case " ${seen_idx[*]:-} " in
      *" $idx "*) : ;;
      *) seen_idx+=("$idx"); SDG_FILE_COUNT=$((SDG_FILE_COUNT + 1)) ;;
    esac
  done < "$findings"

  echo ""
  echo "$SDG_PREFIX: $SDG_FINDING_COUNT finding(s) across $SDG_FILE_COUNT file(s) require attention."
  sdg_note_suppressed
  echo ""

  # --- Part 1: findings grouped by file -------------------------------------
  # key/commit arrive as "-" when empty (a blank field would collapse under IFS=tab), so
  # translate them back to "nothing here" before they reach the report.
  cur=""
  while IFS=$'\t' read -r idx line label key masked count commit blob versions; do
    [ "$key" = "-" ] && key=""
    [ "$commit" = "-" ] && commit=""
    path="${SDG_PATHS[idx]:-(unknown file)}"
    [ -n "$display" ] && path="$display"
    if [ "$idx" != "$cur" ]; then
      [ -n "$cur" ] && printf '\n'
      cur="$idx"
      cur_findings=0
      printf '  %s\n' "$path"
    fi
    cur_findings=$((cur_findings + 1))

    if [ "$cur_findings" -le "$max_lines" ]; then
      detail=""
      [ -n "$key" ] && detail="key=\"$key\"  "
      extra=""
      [ "$count" -gt 1 ] && extra=" (x$count)"
      # In a whole-repo scan the same secret often survives across many revisions of a
      # file. Say so once, rather than repeating a near-identical line for each of them.
      [ "${versions:-1}" -gt 1 ] && extra="$extra (${versions} versions)"
      if [ "$line" -eq 0 ]; then
        locator="(filename)"
      elif [ -n "$commit" ] && [ "$commit" != "-" ]; then
        locator="$commit:$line"
      else
        locator=":$line"
      fi
      printf '  %-22s %-22s %s%s%s\n' "$locator" "$label" "$detail" "$masked" "$extra"
    elif [ "$cur_findings" -eq $((max_lines + 1)) ]; then
      printf '  %-22s %s\n' "..." "(further findings in this file not shown - all are in the list below)"
    fi
  done < "$findings"
  printf '\n'

  # --- Part 2: the explicit list of files to fix ---------------------------
  # Collected in the same pass so each file's line numbers and category list stay
  # consistent with the report above.
  cur=""
  while IFS=$'\t' read -r idx line label key masked count commit blob versions; do
    [ "$key" = "-" ] && key=""
    [ "$commit" = "-" ] && commit=""
    # cur_path stays the real path: sdg_redact has to be able to open it.
    path="${SDG_PATHS[idx]:-(unknown file)}"
    if [ "$idx" != "$cur" ]; then
      if [ -n "$cur" ]; then
        SDG_FIX_FILES+=("$cur_path")
        SDG_FIX_LABELS+=("$cur_labels")
        SDG_FIX_TOTALS+=("$cur_total")
        SDG_FIX_LOCATORS+=("$cur_locators")
      fi
      cur="$idx"; cur_path="$path"; cur_total=0; cur_locators=""; cur_labels=""
    fi
    cur_total=$((cur_total + count))
    if [ "$line" -eq 0 ]; then
      locator="filename"
    elif [ -n "$commit" ] && [ "$commit" != "-" ]; then
      locator="$commit:$line"
    else
      locator="line $line"
    fi
    # A blob that survived N revisions is N chances to leak it; say so in the fix list too.
    [ "${versions:-1}" -gt 1 ] && locator="$locator (${versions} versions)"
    cur_locators="${cur_locators:+$cur_locators, }$locator"
    case ",$cur_labels," in
      *",$label,"*) : ;;
      *) cur_labels="${cur_labels:+$cur_labels,}$label" ;;
    esac
  done < "$findings"
  if [ -n "$cur" ]; then
    SDG_FIX_FILES+=("$cur_path")
    SDG_FIX_LABELS+=("$cur_labels")
    SDG_FIX_TOTALS+=("$cur_total")
    SDG_FIX_LOCATORS+=("$cur_locators")
  fi

  echo "$SDG_PREFIX: files that must be fixed ($SDG_FILE_COUNT):"
  for i in "${!SDG_FIX_FILES[@]}"; do
    # SDG_FIX_FILES always holds real paths (sdg_redact needs them); the display name only
    # ever changes what gets printed.
    show="${SDG_FIX_FILES[$i]}"
    [ -n "$display" ] && show="$display"
    printf '  %s  [%s]  %s finding(s) at %s\n' \
      "$show" "${SDG_FIX_LABELS[$i]}" \
      "${SDG_FIX_TOTALS[$i]}" "${SDG_FIX_LOCATORS[$i]}"
  done
  echo ""
  sdg_engine_warnings
}

# sdg_note_suppressed - suppressions aren't silent: an ignored finding still gets counted,
# so nobody forgets it's there.
sdg_note_suppressed() {
  [ "${SDG_SUPPRESSED:-0}" -gt 0 ] || return 0
  echo "  ($SDG_SUPPRESSED finding(s) suppressed by .sdgignore or an inline 'sdg:ignore' marker)"
}

# --- Prompting ---------------------------------------------------------------

# sdg_prompt_manual_or_overwrite - [m] fix it yourself (nothing is modified, the commit or
# push is blocked) or [o] let the tool rewrite the values in place with placeholders, then
# block anyway so the change can be reviewed before retrying. No TTY (CI, some GUI clients)
# defaults to manual.
#
# SDG_CHOICE=m|o answers without prompting - for scripts and for testing this path.
sdg_prompt_manual_or_overwrite() {
  local choice=""
  case "${SDG_CHOICE:-}" in
    [Mm]*) return 1 ;;
    [Oo]*) return 0 ;;
  esac
  while true; do
    if ! { printf '%s' "$SDG_PREFIX: fix these yourself, or let this tool overwrite (redact) them? [m/o] " > /dev/tty
           read -r choice < /dev/tty; } 2>/dev/null; then
      echo "$SDG_PREFIX: no interactive terminal available - defaulting to manual fix."
      return 1
    fi
    case "$choice" in
      [Mm]*|"") return 1 ;;
      [Oo]*) return 0 ;;
      *) echo "Please answer 'm' (manual) or 'o' (overwrite)." > /dev/tty 2>/dev/null ;;
    esac
  done
}

# --- Redaction ---------------------------------------------------------------

# sdg_redact - rewrite each flagged file with placeholders for exactly the labels the scan
# flagged in it, then stage everything in a single `git add`.
#
# The labels come from the scan pass rather than from re-scanning each file, so this costs
# one read+write per file instead of a full re-diff plus re-scan. Staging stays one call:
# concurrent `git add`s race on .git/index.lock. Set SDG_REDACT_STAGE=0 for callers that
# rewrite something outside the index (a commit message file).
#
# Sets SDG_REDACTED to the files actually rewritten.
sdg_redact() {
  local i path labels one
  local -a records=() changed=()

  SDG_REDACTED=()
  for i in "${!SDG_FIX_FILES[@]}"; do
    path="${SDG_FIX_FILES[$i]}"
    labels=""
    local IFS=','
    for one in ${SDG_FIX_LABELS[$i]}; do
      # secret-file findings have no text to rewrite - the report tells the user to remove
      # or gitignore those files instead.
      sdg_is_manual_only "$one" && continue
      labels="${labels:+$labels,}$one"
    done
    unset IFS
    [ -n "$labels" ] && records+=("$path"$'\t'"$labels")
  done

  [ "${#records[@]}" -eq 0 ] && return 0
  printf '%s\n' "${records[@]}" > "$SDG_WORK/redact.list"

  perl "$SDG_REDACT" < "$SDG_WORK/redact.list" > "$SDG_WORK/redacted.list" 2>> "$SDG_WORK/engine.log"

  [ -s "$SDG_WORK/redacted.list" ] || return 0
  while IFS= read -r path; do
    [ -n "$path" ] && changed+=("$path")
  done < "$SDG_WORK/redacted.list"
  [ "${#changed[@]}" -eq 0 ] && return 0

  SDG_REDACTED=("${changed[@]}")
  sdg_stage_files
  return 0
}

# sdg_stage_files - git add, one call. Kept separate so the message hook can reuse the
# redaction path without ever touching the index.
sdg_stage_files() {
  [ "${SDG_REDACT_STAGE:-1}" = "1" ] || return 0
  [ "${#SDG_REDACTED[@]}" -gt 0 ] || return 0
  git add -- "${SDG_REDACTED[@]}" 2>/dev/null || true
}

# sdg_engine_warnings - surface anything the engine or redactor complained about (files it
# couldn't read, oversized files it declined to rewrite), indented so it reads as part of
# the report.
sdg_engine_warnings() {
  [ -s "$SDG_WORK/engine.log" ] || return 0
  local line
  while IFS= read -r line; do
    case "$line" in
      sdg-suppressed=*|'') continue ;;
      *) printf '  %s\n' "$line" ;;
    esac
  done < "$SDG_WORK/engine.log"
}
