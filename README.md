# sensitive-data-guard

Helps stop customer-specific sensitive information (secrets, internal infra details,
customer names, PII) from ending up in git commits, docs, exported repos, or AI chat
tools (Claude Code, Cursor, and anything else pointed at `~/.agent/skills`).

> **License.** The Software is proprietary and is licensed, not sold, under the
> terms of the [LICENSE](./LICENSE) file in this repository. You may clone, install,
> and use it for your own personal or internal, **non-commercial** purposes. You may
> **not** reproduce, distribute, sell, sublicense, or create derivative works from
> it. **Any commercial use requires the Licensor's prior written consent** — see
> Section 4 of the license and contact `architect@rahul.win`. This is not an
> open-source license.

## What it installs

1. **An agent skill** (`sensitive-data-guard`) — on-demand and automatically-triggered
   semantic review of diffs, docs, and pasted text for things a regex can't reliably
   catch (a customer's company name in prose, for example). Also has an explicit
   **repo/folder anonymize mode**: ask it to scan-and-anonymize a whole repo or folder
   (before exporting/publishing it) and it edits every hit in place — mechanical and
   semantic — using a consistent name→placeholder mapping, then reports a summary.
   Installed once to a canonical `~/.agent/skills/sensitive-data-guard`, symlinked out
   to Claude Code, Cursor, and (best-effort) Gemini — see "How the skill is wired up".
2. **Four machine-wide git hooks**, installed into `core.hooksPath` so they run in *every*
   repo on the machine, not just one:

   | Hook | Scope | On a finding |
   |---|---|---|
   | `pre-commit` | the staged diff | blocks the commit; offers to redact in place |
   | `prepare-commit-msg` | the commit message | aborts the commit; offers to redact the message |
   | `post-commit` | the commit that was just created | warns loudly (it can't un-commit) and says how to `git reset` |
   | `pre-push` | the commits about to be pushed, plus *where* they're going | blocks the push |

   Together they cover the paths a staged-diff hook alone misses: a secret committed
   before this was installed, a commit made with `--no-verify` (which skips `pre-commit`
   and `commit-msg` but **not** `post-commit`), a secret pasted into a commit message,
   and a clean-looking branch pushed to the wrong remote for the first time.
4. **`sdg-scan`** — the same detection engine as a standalone command, for scopes git hooks
   can't see: a whole repo's history, a folder being exported/zipped, or CI. See
   "Scanning a whole repo" below.
4. **A Cursor rule** (`cursor-rule/sensitive-data-guard.mdc`) — a compact pointer to the
   same behavior, so Cursor keeps it in context automatically instead of relying on the
   skill being explicitly invoked. See "Cursor rule" below for global vs. per-project.

Nothing here calls home or uploads anything — it's local git hooks plus a skill file that
runs inside your own agent session.

## What gets detected

Mechanically, in every hook and in `sdg-scan`:

- **Secrets & credentials** — private key material (whole `BEGIN…END` block), AWS access
  keys, AWS secret access keys, JWTs (which also covers Azure AD access tokens),
  GitHub tokens (`ghp_`/`github_pat_`), Slack tokens (`xox*`), Stripe keys (`sk_live_`),
  SendGrid keys, Google API keys (`AIza…`), GCP OAuth tokens (`ya29.…`), **Azure storage
  account keys** (`AccountKey=…` in a connection string), **Azure SAS signatures**
  (`sig=…` on a `core.windows.net`/`azureedge.net` URL or a `SharedAccessSignature`
  parameter), JFrog API keys and access tokens, and generic credential assignments
  (`api_key = "…"`, `password: …`, suffixed names like `DB_PASSWORD_1=…`, hardcoded
  ternary fallbacks like `x ? x : "lit"`) while leaving HCL/Terraform code references alone
  (`data.x.y`, `var.x`, and ARM's `listKeys(...).keys[0].value`)
- **Credential-bearing filenames** — `id_rsa`, `*.pem`/`*.key`/`*.p12`/`*.jks`/`*.keystore`,
  `.env*`, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, `.ssh/`, `.kube/config`,
  `.docker/config.json`, `kubeconfig`, `secrets.*`, `credentials.json`, … A diff of these
  often contains no added text lines at all, so content scanning alone would wave them through
- **Connection strings with inline credentials** — `postgres://user:pw@host`,
  `mongodb+srv://`, `redis://:pw@host`, `ldap://`, `https://user:pw@host` and friends.
  These carry no credential keyword, and the empty-username form doesn't even look like an
  email, so without this rule a database password could be committed with only the host IP
  reported — which reads to a human as "we checked this"
- **Chat webhooks** — Slack and Discord incoming webhook URLs. A leaked webhook lets anyone
  post as the company; that's a phishing channel, not a boring credential
- **Package/registry tokens** — GitLab PATs (`glpat-`), npm (`npm_…`), PyPI (`pypi-…`),
  which are only caught incidentally otherwise, when the word "token" happens to be nearby
- **Kubernetes** — service-account tokens (as JWTs), EKS bearer tokens (`k8s-aws-v1.…`),
  and the `client-key-data` / `client-certificate-data` / `certificate-authority-data`
  base64 blobs of a kubeconfig inlined into a chart, ConfigMap or CI variable
- **Ansible vault headers** — reported, never auto-redacted: the repo holds no plaintext,
  but a vault password stored beside the vault is a real exposure
- **AWS account IDs inside ARNs** — not a credential, but it attributes a leaked key to the
  company
- **Infra details** — public *and* private IPv4 addresses (loopback / `0.0.0.0` / link-local
  `169.254.0.0/16` — the cloud metadata endpoint, which appears in every tutorial / the
  RFC 5737 documentation ranges excluded), emails outside the allowlist
  (`@jfrog.com`, `example.com`, `test.com`)
- **Customer names** on your local denylist
  (`~/.claude/sensitive-data-guard-customers.txt`), matched exactly

A customer's company name *in prose* has no fixed pattern — that's what the skill's
semantic read is for, and why the two halves exist.

## Install

```
git clone <this-repo-url>
cd sensitive-data-guard
./install.sh
```

Re-run `./install.sh` any time to pick up updates (e.g. after a `git pull`) — it's
idempotent and won't touch your customer denylist if it already exists.

`./install.sh --minimal` installs only the `pre-commit` hook (the old staged-diff-only
behavior) and skips `pre-push`, `post-commit`, `prepare-commit-msg` and `sdg-scan`.

## Uninstall

```
./uninstall.sh
```

## The report

Every hook reports the same way: findings grouped by file with the exact `file:line`, the
category, and a masked preview (first 4 characters + `****`) — never a raw value, since
echoing the secret into a terminal or chat log is itself the leak — followed by an
explicit list of the files that have to be fixed, with a finding count and the affected
lines for each one:

```
sensitive-data-guard: 2 finding(s) across 1 file(s) require attention.

  src/config.py
  :1               credential-assignment  key="DB_PASSWORD"  s3cr****
  :4               email                  key="EMAIL"        ops@****

sensitive-data-guard: files that must be fixed (1):
  src/config.py  [credential-assignment,email]  2 finding(s) at line 1, line 4
```

`pre-commit` and `prepare-commit-msg` then offer to fix it themselves (`m`) or redact the
values in place with placeholders and re-stage (`o`), blocking either way so you review
before retrying. No TTY (CI, some GUI clients) defaults to manual.

Placeholders: private keys → `<REDACTED_PRIVATE_KEY_MATERIAL>`, AWS keys →
`<REDACTED_AWS_ACCESS_KEY>`, AWS secret keys → `<REDACTED_AWS_SECRET_KEY>`, JWTs →
`<REDACTED_JWT>`, GitHub → `<REDACTED_GITHUB_TOKEN>`, Slack → `<REDACTED_SLACK_TOKEN>`,
Stripe → `<REDACTED_STRIPE_KEY>`, SendGrid → `<REDACTED_SENDGRID_KEY>`, Google →
`<REDACTED_GOOGLE_API_KEY>`, GCP OAuth → `<REDACTED_GCP_OAUTH_TOKEN>`, Azure storage keys →
`<REDACTED_AZURE_STORAGE_KEY>`, Azure SAS → `<REDACTED_AZURE_SAS_TOKEN>`, JFrog →
`<REDACTED_JFROG_API_KEY>` / `<REDACTED_JFROG_ACCESS_TOKEN>`, GitLab → 
`<REDACTED_GITLAB_TOKEN>`, npm → `<REDACTED_NPM_TOKEN>`, PyPI → `<REDACTED_PYPI_TOKEN>`,
Slack/Discord webhooks → `<REDACTED_SLACK_WEBHOOK>` / `<REDACTED_DISCORD_WEBHOOK>`,
Kubernetes → `<REDACTED_K8S_TOKEN>` / `<REDACTED_K8S_CREDENTIAL>`, AWS account IDs →
`<REDACTED_AWS_ACCOUNT_ID>`, connection-string passwords →
`<REDACTED_URL_CREDENTIAL>` (the scheme, username and host are kept, so the line still
reads as the URL it was), generic credential values → `REDACTED` (key name kept), public
IPs → `203.0.113.10`, private IPs → `10.0.0.1`, emails → `user@example.com`, denylisted
customer names → `<REDACTED_CUSTOMER_NAME>`. They are chosen so a re-scan comes back clean
instead of re-flagging its own output.

[`secret-file`] findings are different: a `.pem` or `.env` has no text to rewrite, so the
hook says so and blocks until you remove it and gitignore it (or move it to an approved
secret store). An `ansible-vault` finding is treated the same way — replacing a ciphertext
with a placeholder would leave you with neither a vault nor a secret.

## Scanning a whole repo

The question a hook can't answer is "is this repo dirty, *ever*?" — about a repo you just
inherited, are about to publish, or want to audit.

```
sdg-scan                # every blob ever committed to this repo (the default)
sdg-scan --reflog       # ...plus objects only the reflog can still reach
sdg-scan --history      # patch-based: which commit introduced each finding
sdg-scan --range v1.0..HEAD
sdg-scan --path ~/my-export    # a folder being zipped/published, not necessarily a repo
sdg-scan --staged              # the staged diff, report only
sdg-scan --ci                  # non-interactive: exits 1, GitHub Actions annotations
```

The default enumerates **unique blobs** rather than rendering every patch, which buys three
things:

- **Cost tracks the size of the repo, not the depth of its history.** No commit cap to
  silently truncate the scan the way a patch-based walk needs one. On a 6,000-commit repo
  it's ~3.4x faster (0.31s vs 1.07s) and, unlike the capped version, actually covers all
  of it.
- **Every version of every file is examined**, including files that were deleted — a secret
  that lived in a file removed three years ago is still on disk, and still reported.
- **Findings name the commits that contain them**, which is what a history rewrite needs:

```
  src/legacy.py
  4dc1ece,6dc6deb:2   url-credential   key="DB"  hunt****
```

One secret that survived twelve revisions of a file is reported once, with
`(12 versions)` rather than twelve near-identical lines.

`--reflog` is worth knowing about: a secret committed and then `git reset` away is no
longer reachable from any ref, but it's still in the object store and still recoverable by
anyone who clones or fetches the repo before garbage collection runs. The default scan
ignores those; `--reflog` includes them.

`--path` uses `git ls-files` inside a repo (so `.gitignore` is respected for free) and
falls back to a directory walk outside one, skipping `node_modules`, `dist`, `.venv`,
`target`, `.terraform` and friends. `--tsv` emits the raw nine-column findings records;
`--quiet` only sets the exit code.

It never edits anything — at these scopes the values are already committed (where editing
the working tree is meaningless) or the scope is an arbitrary folder. Because of that it
also prints the only remediation order that actually works: **rotate the credential first**,
then decide about history. A rewrite only helps if the secret is also no longer valid; the
reverse is not true. Whether the repo has a remote — i.e. whether this may already be
published — changes the advice it gives.

## Suppressing a false positive

In order of preference:

1. **Narrowly ignore one line** — add a trailing comment:
   `const FAKE_KEY = "ghp_..."; // sdg:ignore github-token`
   or `// sdg:ignore` to excuse the whole line. The suppressed finding is still counted
   and reported as suppressed, so it isn't invisible.
2. **Ignore a path** — put globs in `.sdgignore` at the repo root (or a machine-wide
   `~/.claude/sensitive-data-guard-ignore`). `tests/fixtures/**`, `*.min.js`, `build/`
   all work, with `*`, `**` and `?`.
3. **`git commit --no-verify`** — turns the guard off for the whole commit. Deliberately
   blunt; it's a last resort, and `post-commit` will tell you what you committed.

The first two exist because a guard people disable protects nothing.

## sdg-scan — history, folders, CI

```
sdg-scan --history            # every commit reachable from any ref
sdg-scan --range v1.0..HEAD   # an explicit range
sdg-scan --path ~/my-export   # a folder being zipped/published (not necessarily a repo)
sdg-scan --staged             # the staged diff, report only
sdg-scan --history --ci       # non-interactive: exits 1 on findings
```

`--history` is for secrets committed before this guard existed, or with `--no-verify`.
`--path` uses `git ls-files` inside a repo (so `.gitignore` is respected for free) and
falls back to a directory walk outside one, skipping `node_modules`, `dist`, `.venv`,
`target`, `.terraform` and friends. `--ci` exits 1 on findings and, in GitHub Actions,
emits `::error` annotations so they show up inline on the pull request. `--tsv` emits the
raw findings records; `--quiet` only sets the exit code.

It never edits anything — at these scopes the values are already committed (where editing
the working tree is meaningless) or the scope is an arbitrary folder.

## How the skill is wired up

`install.sh` copies `skill/` once to a canonical `~/.agents/skills/sensitive-data-guard`,
which is the **agentskills.io standard path** that a large chunk of the ecosystem reads
from natively:

- OpenCode, Cline, Amp, Codex, GitHub Copilot, Antigravity, Kiro, Warp, Goose, Hermes
  (via `external_dirs`)

No extra linking is needed for those. For tools that use their own non-standard path,
`install.sh` symlinks the canonical copy into them automatically when it detects them:

- Claude Code (`~/.claude/skills`)
- Cursor (`~/.cursor/skills-cursor` or `~/.cursor/skills`)
- Gemini CLI (`~/.gemini/skills`, best-effort)
- OpenCode (`~/.config/opencode/skills`)
- Hermes (`~/.hermes/skills`)
- Windsurf (`~/.codeium/windsurf/skills`)
- Roo Code (`~/.roo/skills`)
- Continue (`~/.continue/skills`, best-effort)

`~/.agent/skills` (singular) is kept as a back-compat symlink for earlier installs.

To wire up a tool that isn't listed (or to install for a tool you plan to install later),
symlink its skills directory to `~/.agents/skills/sensitive-data-guard` yourself — or
re-run `./install.sh` after installing the tool, and it'll pick it up.

### Project-level (so the skill travels with the repo)

`./install.sh --project <path-to-repo>` installs the skill into both
`<path>/.agents/skills/` and `<path>/.claude/skills/` inside that repo, so anyone who
clones it and opens it in any agentskills.io-compatible tool (or Claude Code) has the
skill without running anything.

## Cursor rule

`cursor-rule/sensitive-data-guard.mdc` is a short rule you can wire in two ways:

- **Global (recommended, but manual)**: Cursor's true global "User Rules" live in its
  own Settings UI, not a plain file this script can safely edit. Open Cursor → Settings
  → Rules and paste in the contents of `cursor-rule/sensitive-data-guard.mdc`.
- **Per-project (automatable)**: `./install.sh --cursor-rule <path-to-repo>` copies it
  into `<path-to-repo>/.cursor/rules/sensitive-data-guard.mdc`.

## Customer denylist

The hooks and the skill both check `~/.claude/sensitive-data-guard-customers.txt`
(created empty by `install.sh` on first run, never overwritten after that) — one
customer/company name per line, blank lines and `#`-comments ignored. Matching is
exact/case-insensitive substring only, no semantic understanding — it won't catch a name
that isn't on the list. There's no CRM/Salesforce feed wired up to seed it automatically;
instead, the skill's repo/folder anonymize mode discovers likely customer names from
context (git remote, README, config, docs) during real scans and proposes adding confirmed
ones to this file — so the list grows from actual usage over time. You can also just edit
the file directly.

## How the hooks behave

- Applies to **every repo** on your machine, via `git config --global core.hooksPath`.
- `pre-commit` chains to any repo-local `.git/hooks/pre-commit` first, so it won't break
  tools like the Python `pre-commit` framework that install their own hook file directly.
- **Caveat**: redaction rewrites the whole current working-tree copy of a flagged file. If
  you'd only staged part of it (`git add -p`), the rest of your unstaged edits to it get
  staged too — check `git status` before your next commit.
- **Performance**: the hooks fork no per-line processes. All matching happens in one
  Perl process over the whole diff (`hooks/scan.pl`), and large diffs are split into one
  chunk per core and scanned in parallel. A 1,500-file / 61,000-line staged diff scans in
  about 0.36s where a per-line `grep` implementation took ~3.5 minutes.
- **`pre-push`** blocks on findings in the commits being pushed and tells you to rewrite
  history or rotate the credential (editing the working tree won't help — the value is
  already committed). It also checks the remote: pushing to a remote that isn't
  pre-approved asks for confirmation first, and a token embedded in a remote URL
  (`https://user:ghp_…@github.com/…`, which no diff would ever show) is reported and
  masked. With no TTY, an unapproved remote is allowed but flagged loudly — blocking
  there would break CI, and a guard people disable protects nothing.
- Intentional bypass for false positives: `git commit --no-verify` / `git push --no-verify`.

## Customizing

All knobs are environment variables, so a repo or a teammate can set them without editing
the installed hooks:

| Variable | Default | Effect |
|---|---|---|
| `SDG_CUSTOMER_LIST_FILE` | `~/.claude/sensitive-data-guard-customers.txt` | the denylist |
| `SDG_IGNORE_FILE` | `~/.claude/sensitive-data-guard-ignore` | machine-wide path ignores |
| `SDG_ENTROPY` | off | `1` also flags long high-entropy strings (catches unknown token formats at the cost of false positives) |
| `SDG_ALLOWED_PUSH_REMOTES` | `origin` | remote names/URL substrings that don't prompt |
| `SDG_ALLOW_UNAPPROVED_REMOTE` | unset | `1` treats every remote as pre-approved |
| `SDG_PUSH_SCAN` | `new` | `all` scans every reachable commit, `none` skips content scanning |
| `SDG_MAX_PUSH_COMMITS` | `2000` | per-push scan cap (truncation is reported, never silent) |
| `SDG_POST_COMMIT` | `1` | `0` disables the post-commit hook |
| `SDG_CHECK_MESSAGE` | `1` | `0` disables the commit-message hook |
| `SDG_CHOICE` | unset | `m`/`o` answers the manual-vs-redact prompt without prompting |
| `SDG_PARALLEL_MIN_BYTES` | `262144` | diff size above which the scan is split across cores |
| `SDG_MAX_JOBS` | `8` | cap on parallel scanner processes |
| `SDG_MAX_REDACT_BYTES` | `67108864` | refuse to rewrite a file larger than this (reported, not silent) |
| `SDG_HOOKS_DIR` / `GIT_HOOKS_DIR` | `~/.git-hooks` | where hooks are installed |

To change the rules themselves, edit `hooks/scan.pl` (detection) and `hooks/redact.pl`
(placeholders) — and keep each detection pattern and its redaction symmetrical, or a
redacted file will get re-flagged forever. `./tests/test-engine.sh` checks that
round-trip for every category.

- **Allowlisted email domains** — the `EMAIL_ALLOW` case in `hooks/scan.pl` and the
  matching pattern in `hooks/redact.pl`.
- **Hook install location** — `GIT_HOOKS_DIR=/some/path ./install.sh`

## Tests

```
./tests/test-engine.sh     # detection/redaction, no git required
./tests/test-repo-scan.sh  # the git-facing modes, on throwaway repos
```

`test-engine.sh` covers detection, false positives that must stay quiet, redaction, the
round-trip property (redact, then re-scan clean), suppressions and masking. `test-repo-scan.sh`
covers the whole-repo scan: secrets in the tip, in deleted files, and only in the reflog;
dedup across revisions; commit attribution; the nine-column TSV; and clean-repo behaviour.

## Team distribution

Point teammates at this repo and have them run `./install.sh`. Everything it touches
(`~/.agent/skills/sensitive-data-guard` and its symlinks, the hooks in `~/.git-hooks`,
`~/.claude/sensitive-data-guard-customers.txt`, and the `core.hooksPath` git config) is
local to their own machine — the customer denylist is per-machine and isn't synced or
shared by this repo. For enforcement that doesn't depend on everyone's machine
remembering to install it, run `sdg-scan --history --ci` in CI as well.
