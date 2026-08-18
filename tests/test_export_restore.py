"""End-to-end export -> verify -> restore(dry-run) test against a fake
~/.codex and ~/.claude built in a temp directory. Never touches the real
user home directory.
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import codex_config_backup as ccb

FAKE_OPENAI_KEY = "sk-FAKEFAKEFAKEFAKEFAKEFAKEFAKE123456"
FAKE_OAUTH_TOKEN = "gho_FAKEFAKEFAKEFAKEFAKEFAKEFAKE1234"


class TestExportRestoreRoundtrip(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ccb-test-"))
        self.codex_home = self.tmp / "fake-codex-home"
        self.claude_home = self.tmp / "fake-claude-home"
        self.restore_target_codex = self.tmp / "restore-codex-home"
        self.restore_target_claude = self.tmp / "restore-claude-home"
        self.out_dir = self.tmp / "out"
        self._build_fake_codex_home()
        self._build_fake_claude_home()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _build_fake_codex_home(self):
        root = self.codex_home
        root.mkdir(parents=True)
        (root / "config.toml").write_text(
            'model = "gpt-5.6"\n'
            f'api_key = "{FAKE_OPENAI_KEY}"\n'
            'approval_policy = "on-request"\n'
        )
        (root / "AGENTS.md").write_text("# Agent instructions\nBe concise.\n")
        (root / "auth.json").write_text(json.dumps({"access_token": FAKE_OAUTH_TOKEN}))
        prompts = root / "prompts"
        prompts.mkdir()
        (prompts / "review.md").write_text("Review this diff for bugs.\n")
        sessions = root / "sessions"
        sessions.mkdir()
        (sessions / "2026-08-18.jsonl").write_text('{"leaked_secret": "should-never-be-read"}\n')

    def _build_fake_claude_home(self):
        root = self.claude_home
        root.mkdir(parents=True)
        (root / "settings.json").write_text(json.dumps({
            "theme": "dark",
            "oauthToken": FAKE_OAUTH_TOKEN,
        }))
        (root / "CLAUDE.md").write_text("# Global instructions\nReply concisely.\n")
        skills = root / "skills" / "demo"
        skills.mkdir(parents=True)
        (skills / "SKILL.md").write_text("---\nname: demo\n---\nDemo skill body.\n")
        (root / ".credentials.json").write_text(json.dumps({"token": FAKE_OAUTH_TOKEN}))
        projects = root / "projects"
        projects.mkdir()
        (projects / "transcript.jsonl").write_text('{"secret": "should-never-be-read"}\n')

    def _run_with_env(self, func, args):
        old_codex = os.environ.get("CODEX_CONFIG_BACKUP_CODEX_HOME")
        old_claude = os.environ.get("CODEX_CONFIG_BACKUP_CLAUDE_HOME")
        os.environ["CODEX_CONFIG_BACKUP_CODEX_HOME"] = str(self.codex_home)
        os.environ["CODEX_CONFIG_BACKUP_CLAUDE_HOME"] = str(self.claude_home)
        try:
            return func(args)
        finally:
            if old_codex is None:
                os.environ.pop("CODEX_CONFIG_BACKUP_CODEX_HOME", None)
            else:
                os.environ["CODEX_CONFIG_BACKUP_CODEX_HOME"] = old_codex
            if old_claude is None:
                os.environ.pop("CODEX_CONFIG_BACKUP_CLAUDE_HOME", None)
            else:
                os.environ["CODEX_CONFIG_BACKUP_CLAUDE_HOME"] = old_claude

    def test_full_roundtrip(self):
        parser = ccb.build_parser()

        # 1. export
        export_args = parser.parse_args(["export", "--out", str(self.out_dir)])
        rc = self._run_with_env(ccb.cmd_export, export_args)
        self.assertEqual(rc, 0)
        archives = list(self.out_dir.glob("*.tar.gz"))
        self.assertEqual(len(archives), 1)
        archive_path = archives[0]

        # 2. verify -> must PASS (no leftover secrets)
        verify_args = parser.parse_args(["verify", "--archive", str(archive_path)])
        rc = self._run_with_env(ccb.cmd_verify, verify_args)
        self.assertEqual(rc, 0, "verify should PASS on a freshly exported, redacted archive")

        # sanity: excluded credential files never made it into the archive at all
        import tarfile
        with tarfile.open(archive_path, "r:gz") as tar:
            names = tar.getnames()
        self.assertNotIn("codex/auth.json", names)
        self.assertNotIn("claude/.credentials.json", names)
        self.assertNotIn("codex/sessions/2026-08-18.jsonl", names)
        self.assertNotIn("claude/projects/transcript.jsonl", names)
        self.assertIn("codex/config.toml", names)
        self.assertIn("claude/settings.json", names)
        self.assertIn("claude/skills/demo/SKILL.md", names)
        with tarfile.open(archive_path, "r:gz") as tar:
            config_toml = tar.extractfile("codex/config.toml").read().decode("utf-8")
            settings_json = tar.extractfile("claude/settings.json").read().decode("utf-8")
        self.assertNotIn(FAKE_OPENAI_KEY, config_toml)
        self.assertIn('model = "gpt-5.6"', config_toml)
        self.assertNotIn(FAKE_OAUTH_TOKEN, settings_json)
        self.assertEqual(json.loads(settings_json)["theme"], "dark")

        # 3. restore --dry-run against a fresh empty target: must not write anything
        self.restore_target_codex.mkdir(parents=True)
        self.restore_target_claude.mkdir(parents=True)
        os.environ["CODEX_CONFIG_BACKUP_CODEX_HOME"] = str(self.restore_target_codex)
        os.environ["CODEX_CONFIG_BACKUP_CLAUDE_HOME"] = str(self.restore_target_claude)
        try:
            restore_args = parser.parse_args(["restore", "--archive", str(archive_path), "--dry-run"])
            rc = ccb.cmd_restore(restore_args)
            self.assertEqual(rc, 0)
            self.assertEqual(list(self.restore_target_codex.iterdir()), [])
            self.assertEqual(list(self.restore_target_claude.iterdir()), [])

            # 4. restore --force actually writes, content matches redacted archive
            restore_args = parser.parse_args(["restore", "--archive", str(archive_path), "--force"])
            rc = ccb.cmd_restore(restore_args)
            self.assertEqual(rc, 0)
            restored_toml = (self.restore_target_codex / "config.toml").read_text()
            self.assertIn('model = "gpt-5.6"', restored_toml)
            self.assertNotIn(FAKE_OPENAI_KEY, restored_toml)
            restored_skill = self.restore_target_claude / "skills" / "demo" / "SKILL.md"
            self.assertTrue(restored_skill.exists())
        finally:
            pass


if __name__ == "__main__":
    unittest.main()
