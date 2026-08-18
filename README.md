# codex-config-backup-lite

I move between two Macs a lot, and I got tired of manually copying
`~/.codex` and `~/.claude` over and then second-guessing myself about
whether I'd just dragged a live API key along with it into a dotfiles
repo or a screenshot. This is the tool I ended up writing so I don't
have to think about that part anymore.

It's for anyone running Codex CLI and/or Claude Code on more than one
machine, or who reinstalls often enough that "just copy the config
over" is a recurring chore. `~/.codex` and `~/.claude` mix real
configuration (`config.toml`, `settings.json`, custom skills,
`AGENTS.md` / `CLAUDE.md`) with stuff that should never leave the
machine in plain text (`auth.json`, OAuth tokens, session cookies).
This draws that line automatically instead of you eyeballing every
file each time.

Three commands, roughly in the order you'd actually use them:

- **`export`** walks `~/.codex` and `~/.claude`, keeps only files that
  look like configuration, strips or masks anything that looks like a
  credential, and writes one timestamped `.tar.gz` plus a `manifest.json`
  describing exactly what got included and what got redacted.
- **`restore`** unpacks a snapshot back into `~/.codex` / `~/.claude`.
  It previews by default (`--dry-run`) so it never silently clobbers
  whatever's already on the machine you're restoring onto.
- **`verify`** re-scans an existing snapshot for anything that still
  smells like a live credential. I run this before I ever push a
  backup anywhere public — it's the "did I actually scrub this"
  sanity check.

None of this touches the network. It only reads and writes files on disk.

## Install

No dependencies beyond the Python 3 standard library.

```bash
# Option A: just run the script directly, no install needed
python3 codex_config_backup.py --help

# Option B: install the `codex-config-backup` command onto your PATH
pip install -e .
codex-config-backup --help
```

(`pip install -e .` needs pip >= 21.3 for editable installs from
`pyproject.toml`; if your pip is older, run `pip install --upgrade pip`
first, or just use Option A.)

## Usage

### Export a sanitized snapshot

```bash
codex-config-backup export --out ~/Backups/
# -> ~/Backups/codex-config-backup-20260818T025206Z.tar.gz
```

`--out` can be a directory (a timestamped filename is generated inside
it) or an exact `*.tar.gz` path.

Example output:

```
Wrote /Users/you/Backups/codex-config-backup-20260818T025206Z.tar.gz (6 files, 2 with redacted fields)
  [ok      ] codex/AGENTS.md
  [REDACTED] codex/config.toml
  [ok      ] codex/prompts/review.md
  [ok      ] claude/CLAUDE.md
  [REDACTED] claude/settings.json
  [ok      ] claude/skills/demo/SKILL.md
```

### Verify a snapshot before you share it

```bash
codex-config-backup verify --archive ~/Backups/codex-config-backup-20260818T025206Z.tar.gz
```

```
Scanned 7 file(s) in .../codex-config-backup-20260818T025206Z.tar.gz
PASS: no obvious credentials found in this archive.
```

If something still looks like a live secret, `verify` exits non-zero and
lists exactly which file/field tripped which rule, so you can fix it
before sharing the archive — this is the "does this file actually
belong in a screenshot / pull request / support ticket" gate.

### Restore onto a (new) machine

```bash
# 1. always look first — this is the default even without the flag
codex-config-backup restore --archive backup.tar.gz --dry-run

# 2. only once you're happy with the plan, actually write the files
codex-config-backup restore --archive backup.tar.gz --force
```

`restore` never overwrites anything unless you pass `--force`; the plan
it prints tells you exactly which files are new (`CREATE`) versus which
already exist and would be replaced (`OVERWRITE`).

## What gets included

| Source | Included | Never touched |
|---|---|---|
| `~/.codex/` | `config.toml`, `config.json`, `AGENTS.md`, `instructions.md`, `prompts/**`, `skills/**` | `auth.json`, `sessions/**`, anything else not explicitly listed |
| `~/.claude/` | `settings.json`, `settings.local.json`, `CLAUDE.md`, `skills/**`, `commands/**`, `agents/**`, `mcp.json` | `.credentials.json`, `projects/**` (conversation transcripts), `shell-snapshots/**`, `todos/**`, `statsig/**`, `logs/**` |

This is an **allowlist**, not a blocklist: a file only ends up in the
archive if its path matches one of the patterns above. Known credential
filenames (`auth.json`, `.credentials.json`, `.env`, `cookies.json`, …)
are excluded as a second, redundant safety net even if a future pattern
change would otherwise match them.

## Redaction rules

Every included file's *content* is also scanned and redacted — the
allowlist above only decides which files are opened at all; the rules
below decide what happens to what's inside them.

1. **Key-name based** (JSON and TOML-style `key = "value"` lines): any
   key whose name (case-insensitively) contains `token`, `api_key`,
   `secret`, `password`, `passwd`, `credential`, `cookie`,
   `authorization`, `oauth`, `access_key`, `private_key`,
   `client_secret`, `session_key`, or `bearer` has its value replaced
   with `***REDACTED***`, regardless of what the value looks like.
2. **Value-shape based**: regardless of key name, values that match a
   known credential shape are redacted wherever they appear (including
   free-form text like `AGENTS.md`/`CLAUDE.md`/prompt files) —
   `sk-…` / `sk-ant-…` (OpenAI/Anthropic-style keys), `gho_…` / `ghp_…`
   / `github_pat_…` (GitHub tokens), `xox[baprs]-…` (Slack tokens),
   `AKIA…` (AWS access key IDs), `ya29.…` (Google OAuth tokens), and
   3-segment `eyJ…` JWTs.

Both rules run on every file; `manifest.json` records, per file, whether
anything was redacted and which fields/patterns triggered it — never
the original values.

## Why `restore` defaults to dry-run

Restoring a backup means writing into `~/.codex` and `~/.claude` on
whatever machine you run it on. If that machine already has its own
config (e.g. a different login, different skills, different MCP
servers), a careless restore can silently overwrite work you haven't
backed up yet. `restore` therefore always shows you the exact list of
files it would create or overwrite first, and only writes anything once
you've reviewed that list and explicitly pass `--force`.

## Testing

```bash
python3 -m unittest discover -s tests -v
```

Tests build a fake, temporary `~/.codex`-like / `~/.claude`-like
directory pair (via the `CODEX_CONFIG_BACKUP_CODEX_HOME` /
`CODEX_CONFIG_BACKUP_CLAUDE_HOME` environment variable overrides — see
`default_roots()` in `codex_config_backup.py`) and never touch your real
home directory. Coverage includes: key-based and value-shape-based
redaction, a full export → verify → restore(dry-run) → restore(--force)
round trip, and confirmation that known credential files (`auth.json`,
`.credentials.json`, conversation transcripts) never even get opened.

## Limitations

This only reads and writes local files — it doesn't talk to any
network API and doesn't know anything about Codex/Claude Code
internals beyond what's on disk, so it can't tell you whether a
restored config is actually valid for the version you're running.

The redaction is pattern-based (key names + known token shapes), not a
real secrets-scanning engine. It catches the common cases, but I'd
still glance at the archive yourself and run `verify` before pushing a
backup somewhere public — treat it as a strong first pass, not a
guarantee.

The file allowlist is my best read of what counts as "configuration"
as of August 2026. Codex CLI and Claude Code both change their local
file layout occasionally, so this will need small updates over time.
Open an issue or send a PR if you hit a file I missed.

## License

MIT — see [LICENSE](LICENSE).
