#!/usr/bin/env python3
"""codex-config-backup: export, restore and verify sanitized backups of
OpenAI Codex CLI (~/.codex) and Claude Code (~/.claude) local configuration.

The tool is intentionally small and dependency-free (Python 3.8+ stdlib
only) so it is easy to read, audit and trust before you run it against
your own machine.

Subcommands:
    export   - scan ~/.codex and ~/.claude, redact obvious credentials,
               and write a timestamped tar.gz snapshot + manifest.json
    restore  - unpack a snapshot back into ~/.codex and ~/.claude
               (dry-run by default, --force required to actually write)
    verify   - re-scan an existing snapshot for anything that still
               looks like a live credential, as a pre-publish self-check

See README.md for full documentation.
"""

from __future__ import annotations

import argparse
import fnmatch
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

__version__ = "0.1.0"

# --------------------------------------------------------------------------
# What counts as "config" (safe to look at / potentially share) vs files we
# never even open because they are known credential/session stores.
# Patterns are matched against the path relative to the tool's root
# (e.g. "config.toml", "skills/foo/SKILL.md") using fnmatch, recursively
# for directory patterns ending in "/**".
# --------------------------------------------------------------------------

INCLUDE_PATTERNS: Dict[str, List[str]] = {
    "codex": [
        "config.toml",
        "config.json",
        "AGENTS.md",
        "prompts/**",
        "skills/**",
        "instructions.md",
    ],
    "claude": [
        "settings.json",
        "settings.local.json",
        "CLAUDE.md",
        "skills/**",
        "commands/**",
        "agents/**",
        "mcp.json",
        "mcp_servers.json",
    ],
}

# Extra safety net: even if a file happens to match an include pattern
# above (e.g. a badly named custom skill), never read/export it if its
# basename matches one of these. Belt-and-suspenders against credential
# leakage from a future typo in INCLUDE_PATTERNS.
EXCLUDE_BASENAMES = {
    "auth.json",
    ".credentials.json",
    "credentials.json",
    ".env",
    "cookies.json",
    "session.json",
    "sessions.json",
    "history.jsonl",
    "history.json",
}

EXCLUDE_DIR_NAMES = {
    "projects",  # Claude Code conversation transcripts
    "shell-snapshots",
    "todos",
    "statsig",
    "logs",
    "log",
    "sessions",
    "cache",
    "__pycache__",
    ".git",
}

# Roots we know how to back up. Overridable for tests via env vars so we
# never have to touch a real ~/.codex or ~/.claude during CI/testing.
def default_roots() -> Dict[str, Path]:
    codex_root = Path(os.environ.get("CODEX_CONFIG_BACKUP_CODEX_HOME", "~/.codex")).expanduser()
    claude_root = Path(os.environ.get("CODEX_CONFIG_BACKUP_CLAUDE_HOME", "~/.claude")).expanduser()
    return {"codex": codex_root, "claude": claude_root}


# --------------------------------------------------------------------------
# Redaction rules
# --------------------------------------------------------------------------

# Key names (case-insensitive substring match) that mark a JSON/TOML field
# as "this value is a credential, redact it regardless of what it looks
# like".
SENSITIVE_KEY_SUBSTRINGS = [
    "token",
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "credential",
    "cookie",
    "authorization",
    "oauth",
    "access_key",
    "private_key",
    "client_secret",
    "session_key",
    "bearer",
]

# Value patterns that look like real credentials no matter what key they
# are stored under (catches secrets embedded in free-form text files like
# AGENTS.md / CLAUDE.md / prompts).
VALUE_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("openai_style_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("github_oauth_token", re.compile(r"\bgho_[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_oauth_token", re.compile(r"\bya29\.[A-Za-z0-9_-]{20,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")),
]

REDACTED_MARKER = "***REDACTED***"


def _is_sensitive_key(key: str) -> bool:
    key_low = key.lower()
    return any(s in key_low for s in SENSITIVE_KEY_SUBSTRINGS)


@dataclass
class RedactionResult:
    text: str
    hits: List[str] = field(default_factory=list)  # names of fields/patterns redacted


def redact_json_value(value, key_path: str, hits: List[str]):
    if isinstance(value, dict):
        return _redact_json_dict(value, hits)
    if isinstance(value, list):
        return [redact_json_value(v, key_path, hits) for v in value]
    if isinstance(value, str):
        redacted, matched = _redact_string_value(value)
        if matched:
            hits.append(f"{key_path} (pattern:{','.join(matched)})")
        return redacted
    return value


def _redact_json_dict(d: dict, hits: List[str]) -> dict:
    out = {}
    for k, v in d.items():
        if _is_sensitive_key(k):
            if isinstance(v, (dict, list)):
                # still recurse so we don't accidentally keep nested secrets,
                # but mark the whole subtree as sensitive in the report
                out[k] = redact_json_value(v, k, hits)
                hits.append(f"{k} (key-match, nested)")
            elif v is None or v == "" :
                out[k] = v
            else:
                out[k] = REDACTED_MARKER
                hits.append(f"{k} (key-match)")
        else:
            out[k] = redact_json_value(v, k, hits)
    return out


def _redact_string_value(value: str) -> Tuple[str, List[str]]:
    matched_names = []
    new_value = value
    for name, pattern in VALUE_PATTERNS:
        if pattern.search(new_value):
            matched_names.append(name)
            new_value = pattern.sub(REDACTED_MARKER, new_value)
    return new_value, matched_names


def redact_json_text(text: str) -> RedactionResult:
    data = json.loads(text)
    hits: List[str] = []
    redacted = _redact_json_dict(data, hits) if isinstance(data, dict) else redact_json_value(data, "$", hits)
    return RedactionResult(text=json.dumps(redacted, indent=2, ensure_ascii=False) + "\n", hits=hits)


_LINE_KV_RE = re.compile(r"^(?P<indent>\s*)(?P<key>[A-Za-z0-9_.\-]+)\s*=\s*(?P<quote>[\"'])(?P<value>.*)(?P=quote)\s*(?P<trail>#.*)?$")


def redact_text_line_based(text: str) -> RedactionResult:
    """Line-based redaction for TOML/Markdown/plain-text config files.

    Handles two cases per line:
      1. `key = "value"` (TOML-style) where key looks sensitive -> whole
         value redacted.
      2. Any line containing a value that matches one of VALUE_PATTERNS,
         regardless of key -> just that substring redacted.
    """
    out_lines = []
    hits: List[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        m = _LINE_KV_RE.match(line)
        if m and _is_sensitive_key(m.group("key")):
            trail = m.group("trail") or ""
            new_line = f'{m.group("indent")}{m.group("key")} = "{REDACTED_MARKER}"{(" " + trail) if trail else ""}'
            out_lines.append(new_line)
            hits.append(f"line {lineno}: {m.group('key')} (key-match)")
            continue
        new_line, matched = _redact_string_value(line)
        if matched:
            hits.append(f"line {lineno}: (pattern:{','.join(matched)})")
        out_lines.append(new_line)
    result_text = "\n".join(out_lines)
    if text.endswith("\n"):
        result_text += "\n"
    return RedactionResult(text=result_text, hits=hits)


def redact_file_content(relative_path: str, text: str) -> RedactionResult:
    if relative_path.endswith(".json"):
        try:
            return redact_json_text(text)
        except (json.JSONDecodeError, ValueError):
            # fall back to line-based scanning if the JSON is malformed
            return redact_text_line_based(text)
    return redact_text_line_based(text)


def scan_text_for_leftover_secrets(text: str) -> List[str]:
    """Used by `verify`: report anything that still looks like a live
    credential in already-exported content. Checks both value patterns and
    (for JSON) sensitive key names still holding a non-redacted value."""
    findings = []
    for name, pattern in VALUE_PATTERNS:
        for m in pattern.finditer(text):
            snippet = m.group(0)
            masked = snippet[:6] + "..." if len(snippet) > 6 else snippet
            findings.append(f"value matches {name}: {masked}")
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        data = None
    if isinstance(data, (dict, list)):
        findings.extend(_scan_json_for_sensitive_keys(data))
    else:
        for line in text.splitlines():
            m = _LINE_KV_RE.match(line)
            if m and _is_sensitive_key(m.group("key")) and m.group("value") and REDACTED_MARKER not in m.group("value"):
                if m.group("value").strip():
                    findings.append(f"key '{m.group('key')}' holds a non-redacted value")
    return findings


def _scan_json_for_sensitive_keys(node, path: str = "$") -> List[str]:
    findings = []
    if isinstance(node, dict):
        for k, v in node.items():
            p = f"{path}.{k}"
            if _is_sensitive_key(k) and isinstance(v, str) and v and REDACTED_MARKER not in v:
                findings.append(f"key '{p}' holds a non-redacted value")
            findings.extend(_scan_json_for_sensitive_keys(v, p))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            findings.extend(_scan_json_for_sensitive_keys(v, f"{path}[{i}]"))
    return findings


# --------------------------------------------------------------------------
# File discovery
# --------------------------------------------------------------------------

def _matches_any(rel_posix: str, patterns: List[str]) -> bool:
    for pat in patterns:
        if pat.endswith("/**"):
            prefix = pat[:-3]
            if rel_posix == prefix.rstrip("/") or rel_posix.startswith(prefix):
                return True
        elif fnmatch.fnmatch(rel_posix, pat):
            return True
    return False


def discover_files(root: Path, patterns: List[str]) -> List[Path]:
    """Return files under `root` that match `patterns` and are not
    excluded, as absolute paths. Silently skips a root that doesn't
    exist."""
    if not root.exists():
        return []
    found: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIR_NAMES and not d.startswith(".git")]
        for fname in filenames:
            if fname in EXCLUDE_BASENAMES:
                continue
            abspath = Path(dirpath) / fname
            rel = abspath.relative_to(root).as_posix()
            if _matches_any(rel, patterns):
                found.append(abspath)
    return sorted(found)


# --------------------------------------------------------------------------
# export
# --------------------------------------------------------------------------

def cmd_export(args: argparse.Namespace) -> int:
    roots = default_roots()
    out_path = Path(args.out).expanduser()
    looks_like_archive_file = out_path.suffix in (".gz", ".tgz") or out_path.name.endswith(".tar.gz")
    if not looks_like_archive_file:
        # Treat --out as a directory (created if missing) and generate a
        # timestamped filename inside it, so callers don't have to invent
        # a unique name themselves.
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_path = out_path / f"codex-config-backup-{timestamp}.tar.gz"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    manifest = {
        "tool": "codex-config-backup",
        "tool_version": __version__,
        "export_time": datetime.now(timezone.utc).isoformat(),
        "files": [],
    }

    with tarfile.open(out_path, "w:gz") as tar:
        for source_name, root in roots.items():
            patterns = INCLUDE_PATTERNS[source_name]
            files = discover_files(root, patterns)
            for abspath in files:
                rel = abspath.relative_to(root).as_posix()
                archive_rel = f"{source_name}/{rel}"
                try:
                    raw = abspath.read_text(encoding="utf-8")
                except (UnicodeDecodeError, OSError) as exc:
                    manifest["files"].append({
                        "path": archive_rel,
                        "skipped": True,
                        "reason": str(exc),
                    })
                    continue
                result = redact_file_content(rel, raw)
                data_bytes = result.text.encode("utf-8")
                info = tarfile.TarInfo(name=archive_rel)
                info.size = len(data_bytes)
                info.mtime = int(datetime.now(timezone.utc).timestamp())
                tar.addfile(info, io.BytesIO(data_bytes))
                manifest["files"].append({
                    "path": archive_rel,
                    "size": len(data_bytes),
                    "redacted": bool(result.hits),
                    "redacted_fields": result.hits,
                })

        manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        info = tarfile.TarInfo(name="manifest.json")
        info.size = len(manifest_bytes)
        info.mtime = int(datetime.now(timezone.utc).timestamp())
        tar.addfile(info, io.BytesIO(manifest_bytes))

    total = len(manifest["files"])
    redacted_count = sum(1 for f in manifest["files"] if f.get("redacted"))
    print(f"Wrote {out_path} ({total} files, {redacted_count} with redacted fields)")
    for f in manifest["files"]:
        flag = "REDACTED" if f.get("redacted") else ("SKIPPED" if f.get("skipped") else "ok")
        print(f"  [{flag:8}] {f['path']}")
    return 0


# --------------------------------------------------------------------------
# restore
# --------------------------------------------------------------------------

def cmd_restore(args: argparse.Namespace) -> int:
    roots = default_roots()
    archive_path = Path(args.archive).expanduser()
    if not archive_path.exists():
        print(f"error: archive not found: {archive_path}", file=sys.stderr)
        return 1

    dry_run = not args.force or args.dry_run
    if args.force and args.dry_run:
        print("note: --dry-run overrides --force; nothing will be written")

    with tarfile.open(archive_path, "r:gz") as tar:
        members = [m for m in tar.getmembers() if m.isfile() and m.name != "manifest.json"]
        plan = []
        for m in members:
            parts = m.name.split("/", 1)
            if len(parts) != 2 or parts[0] not in roots:
                continue
            source_name, rel = parts
            dest = roots[source_name] / rel
            exists = dest.exists()
            plan.append((m, source_name, rel, dest, exists))

        print(f"Restore plan from {archive_path} ({'DRY RUN' if dry_run else 'WRITING'}):")
        for m, source_name, rel, dest, exists in plan:
            action = "OVERWRITE" if exists else "CREATE"
            print(f"  [{action:9}] {dest}")

        if dry_run:
            print(f"\n{len(plan)} file(s) would be affected. Re-run with --force to actually write them.")
            return 0

        written = 0
        for m, source_name, rel, dest, exists in plan:
            dest.parent.mkdir(parents=True, exist_ok=True)
            fobj = tar.extractfile(m)
            if fobj is None:
                continue
            data = fobj.read()
            dest.write_bytes(data)
            written += 1
        print(f"\nWrote {written} file(s).")
        return 0


# --------------------------------------------------------------------------
# verify
# --------------------------------------------------------------------------

def cmd_verify(args: argparse.Namespace) -> int:
    archive_path = Path(args.archive).expanduser()
    if not archive_path.exists():
        print(f"error: archive not found: {archive_path}", file=sys.stderr)
        return 1

    problems: List[str] = []
    file_count = 0
    with tarfile.open(archive_path, "r:gz") as tar:
        for m in tar.getmembers():
            if not m.isfile():
                continue
            fobj = tar.extractfile(m)
            if fobj is None:
                continue
            raw = fobj.read()
            file_count += 1
            if m.name == "manifest.json":
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                problems.append(f"{m.name}: not valid UTF-8, could not scan")
                continue
            findings = scan_text_for_leftover_secrets(text)
            for f in findings:
                problems.append(f"{m.name}: {f}")

    print(f"Scanned {file_count} file(s) in {archive_path}")
    if problems:
        print(f"FAIL: {len(problems)} possible credential leak(s) found:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("PASS: no obvious credentials found in this archive.")
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codex-config-backup",
        description="Export, restore and verify sanitized backups of Codex CLI and Claude Code local config.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_export = sub.add_parser("export", help="scan ~/.codex and ~/.claude and write a sanitized tar.gz snapshot")
    p_export.add_argument("--out", required=True, help="output path (file or directory) for the tar.gz snapshot")
    p_export.set_defaults(func=cmd_export)

    p_restore = sub.add_parser("restore", help="restore a snapshot into ~/.codex and ~/.claude")
    p_restore.add_argument("--archive", required=True, help="path to a tar.gz snapshot produced by `export`")
    p_restore.add_argument("--dry-run", action="store_true", help="preview only, write nothing (default behavior)")
    p_restore.add_argument("--force", action="store_true", help="actually write files (required to restore for real)")
    p_restore.set_defaults(func=cmd_restore)

    p_verify = sub.add_parser("verify", help="re-scan a snapshot for leftover credentials before you share it")
    p_verify.add_argument("--archive", required=True, help="path to a tar.gz snapshot produced by `export`")
    p_verify.set_defaults(func=cmd_verify)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
