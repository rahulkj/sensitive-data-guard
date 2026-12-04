#!/usr/bin/env bash
# Installs the sensitive-data-guard Claude Code / Cursor skill and its companion
# machine-wide git pre-commit hook. Safe to re-run (idempotent).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL_NAME="sensitive-data-guard"
GIT_HOOKS_DIR="${GIT_HOOKS_DIR:-$HOME/.git-hooks}"
FORCE=0
YES=0
MINIMAL=0
CURSOR_RULE_TARGET=""
CURSOR_RULE_SWEEP_ROOT=""
PROJECT_TARGET=""

args=("$@")
i=0
while [ "$i" -lt "${#args[@]}" ]; do
  arg="${args[$i]}"
  case "$arg" in
    --force) FORCE=1 ;;
    --yes) YES=1 ;;
    --minimal) MINIMAL=1 ;;
    --cursor-rule)
      i=$((i+1))
      CURSOR_RULE_TARGET="${args[$i]:-}"
      ;;
    --cursor-rule-sweep)
      i=$((i+1))
      CURSOR_RULE_SWEEP_ROOT="${args[$i]:-}"
      ;;
    --project)
      i=$((i+1))
      PROJECT_TARGET="${args[$i]:-}"
      ;;
    -h|--help)
      echo "Usage: $0 [--force] [--minimal] [--cursor-rule <repo-path>] [--cursor-rule-sweep <root>] [--project <repo-path>] [--yes]"
      echo ""
      echo "  --force                    point git's global core.hooksPath at $GIT_HOOKS_DIR"
      echo "                             even if it's already set to something else"
      echo "  --minimal                  install only the pre-commit hook (staged diff),"
      echo "                             skipping pre-push/post-commit/prepare-commit-msg/sdg-scan"
      echo "  --cursor-rule <dir>        also copy the Cursor rule into <dir>/.cursor/rules/"
      echo "  --cursor-rule-sweep <root> find every git repo under <root> and copy the rule"
      echo "                             into each (prints the list, asks before writing"
      echo "                             unless --yes)"
      echo "  --project <dir>            also install the skill into <dir>/.agents/skills/ and"
      echo "                             <dir>/.claude/skills/ so it travels with that repo"
      echo "  --yes                      skip the sweep confirmation prompt"
      echo ""
      echo "Env vars:"
      echo "  GIT_HOOKS_DIR   where to install the hook (default: \$HOME/.git-hooks)"
      exit 0
      ;;
  esac
  i=$((i+1))
done

# find_git_repos ROOT — prints one repo root per line (the parent of each .git dir found),
# skipping directories that are either huge/irrelevant on macOS (Library, caches) or would
# just waste time being descended into (dependency dirs, .git internals).
find_git_repos() {
  local root="$1"
  find "$root" \( \
      -path "*/Library" -o -path "*/.Trash" -o -path "*/node_modules" \
      -o -path "*/.cache" -o -path "*/.npm" -o -path "*/.cargo" -o -path "*/.rustup" \
      -o -path "*/.nvm" -o -path "*/vendor" -o -path "*/.git/*" \
    \) -prune -o -type d -name ".git" -print 2>/dev/null \
    | while IFS= read -r gitdir; do dirname "$gitdir"; done
}

echo "==> License"
echo "    This software is proprietary (LICENSE in this repo) and is licensed for"
echo "    personal/internal non-commercial use only. It may not be reproduced,"
echo "    distributed, or sold. Any commercial use requires the Licensor's prior"
echo "    written consent (contact architect@rahul.win). By continuing you accept"
echo "    the license terms."
echo ""

# Single canonical copy. It lives at ~/.agents/skills (plural) — the agentskills.io
# standard path that OpenCode, Cline, Amp, Codex, GitHub Copilot, Antigravity, Kiro,
# Warp, Goose, Hermes (external dirs) and others all read from natively, so a large
# chunk of the ecosystem picks it up with no per-tool linking at all.
# ~/.agent/skills (singular) is kept as a symlink for back-compat with earlier installs.
CANONICAL="$HOME/.agents/skills"
echo "==> Installing canonical skill copy"
mkdir -p "$CANONICAL"
rm -rf "${CANONICAL:?}/$SKILL_NAME"
cp -R "$SCRIPT_DIR/skill" "$CANONICAL/$SKILL_NAME"
echo "    -> $CANONICAL/$SKILL_NAME"

mkdir -p "$HOME/.agent/skills"
if [ -e "$HOME/.agent/skills/$SKILL_NAME" ] && [ ! -L "$HOME/.agent/skills/$SKILL_NAME" ]; then
  rm -rf "$HOME/.agent/skills/$SKILL_NAME"
fi
ln -sfn "$CANONICAL/$SKILL_NAME" "$HOME/.agent/skills/$SKILL_NAME"
echo "    -> $HOME/.agent/skills/$SKILL_NAME (symlink, for back-compat)"

# link_skill TARGET_DIR TOOL_LABEL — symlinks TARGET_DIR/$SKILL_NAME to the canonical
# copy, replacing whatever was there before (an old full copy, or a stale symlink).
link_skill() {
  local target_dir="$1" tool_label="$2" link_path
  mkdir -p "$target_dir"
  link_path="$target_dir/$SKILL_NAME"
  if [ -e "$link_path" ] || [ -L "$link_path" ]; then
    rm -rf "$link_path"
  fi
  ln -s "$CANONICAL/$SKILL_NAME" "$link_path"
  echo "==> Linked for $tool_label"
  echo "    -> $link_path -> $CANONICAL/$SKILL_NAME"
}

link_skill "$HOME/.claude/skills" "Claude Code"

CURSOR_SKILLS_DIR=""
if [ -d "$HOME/.cursor/skills-cursor" ]; then
  CURSOR_SKILLS_DIR="$HOME/.cursor/skills-cursor"
elif [ -d "$HOME/.cursor" ]; then
  CURSOR_SKILLS_DIR="$HOME/.cursor/skills"
fi
if [ -n "$CURSOR_SKILLS_DIR" ]; then
  link_skill "$CURSOR_SKILLS_DIR" "Cursor"
else
  echo "==> Cursor not detected (no ~/.cursor), skipping Cursor skill link"
fi

if [ -d "$HOME/.gemini" ]; then
  echo "==> Gemini detected — linking into ~/.gemini/skills (best-effort)."
  echo "    (Gemini CLI's actual skill-discovery convention isn't confirmed — verify it's"
  echo "    actually picked up; if not, the symlink is harmless to remove.)"
  link_skill "$HOME/.gemini/skills" "Gemini (best-effort)"
else
  echo "==> Gemini not detected (no ~/.gemini), skipping"
fi

if [ -d "$HOME/.config/opencode" ]; then
  link_skill "$HOME/.config/opencode/skills" "OpenCode"
else
  echo "==> OpenCode not detected (no ~/.config/opencode), skipping"
fi

if [ -d "$HOME/.hermes" ]; then
  link_skill "$HOME/.hermes/skills" "Hermes (best-effort; also scans ~/.agents/skills via external_dirs)"
else
  echo "==> Hermes not detected (no ~/.hermes), skipping"
fi

if [ -d "$HOME/.codeium/windsurf" ]; then
  link_skill "$HOME/.codeium/windsurf/skills" "Windsurf"
else
  echo "==> Windsurf not detected (no ~/.codeium/windsurf), skipping"
fi

if [ -d "$HOME/.roo" ]; then
  link_skill "$HOME/.roo/skills" "Roo Code"
else
  echo "==> Roo Code not detected (no ~/.roo), skipping"
fi

if [ -d "$HOME/.continue" ]; then
  link_skill "$HOME/.continue/skills" "Continue (best-effort)"
else
  echo "==> Continue not detected (no ~/.continue), skipping"
fi

echo ""
echo "==> Cross-agent standard path (automatic discovery)"
echo "    The canonical copy lives at ~/.agents/skills/$SKILL_NAME, which is read by"
echo "    default by OpenCode, Cline, Amp, Codex, GitHub Copilot, Antigravity, Kiro,"
echo "    Warp, Goose and Hermes (via external_dirs). No extra linking is needed for"
echo "    those - they pick it up on their own."

if [ -n "$PROJECT_TARGET" ]; then
  if [ -d "$PROJECT_TARGET" ]; then
    echo ""
    echo "==> Installing project-local skill copy into $PROJECT_TARGET"
    # Both paths, so the skill is found whether the repo is opened in Claude Code or in
    # any agentskills.io-compatible tool.
    for _p in "$PROJECT_TARGET/.agents/skills" "$PROJECT_TARGET/.claude/skills"; do
      mkdir -p "$_p"
      rm -rf "$_p/$SKILL_NAME"
      ln -s "$CANONICAL/$SKILL_NAME" "$_p/$SKILL_NAME"
      echo "    -> $_p/$SKILL_NAME"
    done
  else
    echo "==> --project target not found, skipping: $PROJECT_TARGET" >&2
  fi
fi

if [ -n "$CURSOR_RULE_TARGET" ]; then
  if [ -d "$CURSOR_RULE_TARGET" ]; then
    mkdir -p "$CURSOR_RULE_TARGET/.cursor/rules"
    cp "$SCRIPT_DIR/cursor-rule/sensitive-data-guard.mdc" "$CURSOR_RULE_TARGET/.cursor/rules/sensitive-data-guard.mdc"
    echo "==> Installed Cursor project rule (this repo only)"
    echo "    -> $CURSOR_RULE_TARGET/.cursor/rules/sensitive-data-guard.mdc"
  else
    echo "==> --cursor-rule target not found, skipping: $CURSOR_RULE_TARGET" >&2
  fi
fi

if [ -n "$CURSOR_RULE_SWEEP_ROOT" ]; then
  echo "==> Scanning for git repos under $CURSOR_RULE_SWEEP_ROOT (this may take a moment)..."
  sweep_repos="$(find_git_repos "$CURSOR_RULE_SWEEP_ROOT")"
  sweep_count=0
  if [ -n "$sweep_repos" ]; then
    sweep_count="$(printf '%s\n' "$sweep_repos" | grep -c .)"
  fi
  echo "==> Found $sweep_count git repo(s):"
  printf '%s\n' "$sweep_repos" | sed 's/^/    /'

  proceed=0
  if [ "$sweep_count" -eq 0 ]; then
    proceed=0
  elif [ "$YES" -eq 1 ]; then
    proceed=1
  elif [ -r /dev/tty ]; then
    printf '%s' "Add the Cursor rule to all $sweep_count repo(s) above? [y/N] " > /dev/tty
    read -r sweep_confirm < /dev/tty || sweep_confirm=""
    case "$sweep_confirm" in [Yy]*) proceed=1 ;; esac
  else
    echo "==> No terminal to confirm on — re-run with --yes to apply without prompting."
  fi

  if [ "$proceed" -eq 1 ]; then
    while IFS= read -r repo; do
      [ -z "$repo" ] && continue
      mkdir -p "$repo/.cursor/rules"
      cp "$SCRIPT_DIR/cursor-rule/sensitive-data-guard.mdc" "$repo/.cursor/rules/sensitive-data-guard.mdc"
    done <<<"$sweep_repos"
    echo "==> Installed the Cursor rule in $sweep_count repo(s)"
  elif [ "$sweep_count" -gt 0 ]; then
    echo "==> Not applied — nothing written."
  fi
fi

echo ""
echo "==> Installing git hooks"
mkdir -p "$GIT_HOOKS_DIR"
# sdglib.sh/scan.pl/redact.pl are the shared engine every hook below calls into; they're
# installed alongside the hooks themselves rather than referenced from the skill directory.
for _f in sdglib.sh scan.pl redact.pl pre-commit pre-push post-commit prepare-commit-msg sdg-scan; do
  cp "$SCRIPT_DIR/hooks/$_f" "$GIT_HOOKS_DIR/$_f"
  chmod +x "$GIT_HOOKS_DIR/$_f"
done
if [ "$MINIMAL" = "1" ]; then
  rm -f "$GIT_HOOKS_DIR/pre-push" "$GIT_HOOKS_DIR/post-commit" \
        "$GIT_HOOKS_DIR/prepare-commit-msg" "$GIT_HOOKS_DIR/sdg-scan"
  echo "    -> $GIT_HOOKS_DIR/pre-commit (--minimal: staged-diff hook only)"
  echo "    -> engine: sdglib.sh scan.pl redact.pl"
else
  echo "    -> $GIT_HOOKS_DIR/pre-commit          staged diff"
  echo "    -> $GIT_HOOKS_DIR/prepare-commit-msg  commit messages (survives --no-verify)"
  echo "    -> $GIT_HOOKS_DIR/post-commit         safety net for --no-verify commits"
  echo "    -> $GIT_HOOKS_DIR/pre-push            commits about to be pushed + push target"
  echo "    -> $GIT_HOOKS_DIR/sdg-scan            history / folder / CI scans"
  echo "    -> engine: sdglib.sh scan.pl redact.pl"
fi

echo ""
echo "==> Creating customer denylist (empty — populate it yourself)"
CUSTOMER_LIST_FILE="$HOME/.claude/sensitive-data-guard-customers.txt"
if [ ! -e "$CUSTOMER_LIST_FILE" ]; then
  mkdir -p "$HOME/.claude"
  cat > "$CUSTOMER_LIST_FILE" <<'EOF'
# sensitive-data-guard customer denylist — one name per line, blank lines and
# #-comments ignored. Exact/case-insensitive substring match only (no semantic
# understanding) — the pre-commit hook redacts any staged line containing one
# of these names. Add every spelling/casing variant you actually use, e.g.:
#
# Acme Corp
# Acme Corporation
EOF
  echo "    -> $CUSTOMER_LIST_FILE (edit it to add your customer names)"
else
  echo "    -> $CUSTOMER_LIST_FILE already exists, leaving it as-is"
fi

existing_hooks_path="$(git config --global core.hooksPath || true)"

if [ -z "$existing_hooks_path" ]; then
  git config --global core.hooksPath "$GIT_HOOKS_DIR"
  echo "==> Set 'git config --global core.hooksPath' to $GIT_HOOKS_DIR"
elif [ "$existing_hooks_path" = "$GIT_HOOKS_DIR" ]; then
  echo "==> core.hooksPath already points here, nothing to change"
elif [ "$FORCE" -eq 1 ]; then
  echo "==> Overriding existing core.hooksPath ($existing_hooks_path) with $GIT_HOOKS_DIR (--force)"
  git config --global core.hooksPath "$GIT_HOOKS_DIR"
else
  echo ""
  echo "==> NOT changing your git config — core.hooksPath is already set to:"
  echo "        $existing_hooks_path"
  echo "    The hook was installed at $GIT_HOOKS_DIR/pre-commit, but git won't run it"
  echo "    machine-wide until core.hooksPath points there. Either:"
  echo "      - merge $GIT_HOOKS_DIR/pre-commit into your existing hooks at"
  echo "        $existing_hooks_path, or"
  echo "      - re-run this script with --force to switch core.hooksPath to"
  echo "        $GIT_HOOKS_DIR (it still chains to any repo-local"
  echo "        .git/hooks/pre-commit, but won't chain to hooks living in"
  echo "        $existing_hooks_path)"
fi

echo ""
echo "Done. Sanity check: in any repo, 'git add' a file containing"
echo "  an AWS-shaped key (AKIA followed by 16 uppercase alphanumerics)"
echo "and try to commit it — it should be blocked."
echo ""
echo "Skill discovery: the skill is at $CANONICAL/$SKILL_NAME, which is read by"
echo "default by OpenCode, Cline, Amp, Codex, GitHub Copilot, Antigravity, Kiro, Warp,"
echo "Goose and Hermes (via external_dirs). Tool-specific links were created above for"
echo "Claude Code, Cursor, Gemini, OpenCode, Hermes, Windsurf, Roo Code and Continue."