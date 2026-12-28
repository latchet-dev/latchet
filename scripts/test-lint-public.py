#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/lint-public.py prose and style gates."""

import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("lint_public", HERE / "lint-public.py")
lint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lint)


class ProseLintTests(unittest.TestCase):
    def _run_on_file(self, rel, body, allowlist=()):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8")
            return list(lint.content_errors(root, [rel], allowlist=allowlist))

    def test_en_banned_marketing_phrases(self):
        # Construct banned inputs dynamically so this test file stays lint-clean.
        phrase_a = "This provides " + "sea" + "mless" + " and " + "rob" + "ust" + " networking.\n"
        errs = self._run_on_file("docs/sample.md", phrase_a)
        self.assertTrue(any("banned marketing phrase" in e for e in errs), errs)

        phrase_b = "I" + "n toda" + "y's world, " + "lev" + "erage" + " our " + "one-" + "stop" + " kit.\n"
        errs_b = self._run_on_file("docs/sample.md", phrase_b)
        self.assertTrue(any("banned marketing phrase" in e for e in errs_b), errs_b)

    def test_zh_banned_marketing_phrases(self):
        body = (
            "\u672c\u5de5\u5177\u63d0\u4f9b" + "\u65e0\u7f1d" + "\u4e14" + "\u8f7b\u677e" + "\u7684\u63a5\u5165\u65b9\u5f0f\u3002\n"
        )
        errs = self._run_on_file("README.zh.md", body)
        self.assertTrue(any("banned marketing phrase (zh)" in e for e in errs), errs)

    def test_triple_parallelism_en_and_zh(self):
        en_body = (
            "The daemon runs locally with "
            + "no root, "
            + "no virtual interface, and "
            + "no public ingress.\n"
        )
        errs_en = self._run_on_file("docs/sample.md", en_body)
        self.assertTrue(any("triple parallelism" in e for e in errs_en), errs_en)

        zh_body = (
            "\u63a5\u5165\u8fc7\u7a0b"
            + "\u65e0\u9700" + "\u6743\u9650\uff0c"
            + "\u65e0\u9700" + "\u865a\u62df\u7f51\u5361\uff0c"
            + "\u65e0\u9700" + "\u516c\u7f51\u7aef\u53e3\u3002\n"
        )
        errs_zh = self._run_on_file("README.zh.md", zh_body)
        self.assertTrue(any("triple parallelism" in e for e in errs_zh), errs_zh)

    def test_duplicate_claim_in_paragraph_and_contrast_allowance(self):
        dup_para = (
            "The client stores the verified key locally across process restarts safely. "
            "Across process restarts the client still stores that verified key locally.\n"
        )
        errs = self._run_on_file("docs/sample.md", dup_para)
        self.assertTrue(any("duplicate claim in paragraph" in e for e in errs), errs)

        contrast_para = (
            "An endpoint that does not answer within the window is skipped immediately. "
            "However, an endpoint that answered before is retried first next time.\n"
        )
        errs_ok = self._run_on_file("docs/sample.md", contrast_para)
        self.assertEqual(errs_ok, [])

    def test_zh_duplicate_claim_in_paragraph(self):
        zh_dup = (
            "\u8282\u70b9\u542f\u52a8\u540e\u4f1a\u628a\u670d\u52a1\u5668\u516c\u94a5\u5199\u5165\u672c\u5730\u72b6\u6001\u76ee\u5f55\u4fdd\u5b58\u3002"
            "\u542f\u52a8\u4e4b\u540e\u8282\u70b9\u8fd8\u4f1a\u5c06\u670d\u52a1\u5668\u516c\u94a5\u4fdd\u5b58\u5230\u672c\u5730\u72b6\u6001\u76ee\u5f55\u3002\n"
        )
        errs = self._run_on_file("README.zh.md", zh_dup)
        self.assertTrue(any("duplicate claim in paragraph" in e for e in errs), errs)

    def test_allowlist_requires_reason_and_permits_justified_match(self):
        with self.assertRaises(ValueError):
            lint.validate_allowlist((("docs/sample.md", "triple parallelism", "no a, no b, no c", "   "),))

        snippet = "no socket, " + "no port, " + "no key"
        body = f"The check runs offline: {snippet}.\n"
        allow = (("docs/sample.md", "triple parallelism", snippet, "Exhaustive list of absent test inputs."),)
        self.assertEqual(self._run_on_file("docs/sample.md", body, allowlist=allow), [])

    def test_oss_release_hygiene_rules(self):
        st_body = "curl -fsSL https://get." + "st" + "aging.latchet.dev/sdk/pkg.tgz\n"
        errs_st = self._run_on_file("docs/sample.md", st_body)
        self.assertTrue(any("staging URL or marker" in e for e in errs_st), errs_st)

        org_body = "docker pull ghcr.io/" + "su" + "zukaa-a/latchet:latest\n"
        errs_org = self._run_on_file("docs/sample.md", org_body)
        self.assertTrue(any("retired organization" in e for e in errs_org), errs_org)

        dev_body = "Measured on v0.4." + "0-dev.\n"
        errs_dev = self._run_on_file("docs/sample.md", dev_body)
        self.assertTrue(any("development version" in e for e in errs_dev), errs_dev)
        allow = (("docs/sample.md", "development version", "0.4." + "0-dev", "Legacy snapshot."),)
        self.assertEqual(self._run_on_file("docs/sample.md", dev_body, allowlist=allow), [])

        mail_body = "Write to security" + "@" + "latchet.dev.\n"
        errs_mail = self._run_on_file("SECURITY.md", mail_body)
        self.assertTrue(any("email address" in e for e in errs_mail), errs_mail)

    def test_browser_socket_exemption_in_repo_and_go_mirror(self):
        socket = 'exists("/tmp/.' + "X" + "11" + "-unix/" + "X" + '0")\n'
        self.assertEqual(self._run_on_file("crates/latchet-cli/src/sys/browser.rs", socket), [])
        self.assertEqual(self._run_on_file("native/crates/latchet-cli/src/sys/browser.rs", socket), [])
        errs_other = self._run_on_file("crates/latchet-cli/src/sys/other.rs", socket)
        self.assertTrue(any("project plan ID" in e for e in errs_other), errs_other)
        errs_unrelated = self._run_on_file("native/crates/latchet-cli/src/sys/browser.rs", "// " + "P" + "1\n")
        self.assertTrue(any("project plan ID" in e for e in errs_unrelated), errs_unrelated)

    def test_workflow_action_sha_pinning(self):
        unpinned = (
            "name: ci\non:\n  workflow_dispatch:\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - uses: actions/checkout@v4\n"
        )
        errs_unpinned = self._run_on_file(".github/workflows/ci.yml", unpinned)
        self.assertTrue(any("40-char commit SHA" in e for e in errs_unpinned), errs_unpinned)

        no_comment = (
            "name: ci\non:\n  workflow_dispatch:\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262\n"
        )
        errs_comment = self._run_on_file("scripts/mirrors/latchet-go/ci.yml", no_comment)
        self.assertTrue(any("version comment" in e for e in errs_comment), errs_comment)

        pinned = (
            "name: ci\non:\n  workflow_dispatch:\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n"
            "      - uses: dtolnay/rust-toolchain@62b06d8e4ae0728df1020d4e7e75e9a881fca394 # 1.91.0\n"
        )
        self.assertEqual(self._run_on_file(".github/workflows/ci.yml", pinned), [])

    def test_zh_docs_prose_cli_and_freshness_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            en_path = root / "docs" / "sample.md"
            en_path.parent.mkdir(parents=True, exist_ok=True)
            en_text = "# Sample\n\nRun `latchet status`.\n"
            en_path.write_text(en_text, encoding="utf-8")
            en_sha = hashlib.sha256(en_text.encode("utf-8")).hexdigest()

            zh_path = root / "docs" / "zh" / "sample.md"
            zh_path.parent.mkdir(parents=True, exist_ok=True)

            # Clean fresh zh docs pass.
            zh_clean = f"<!-- source-sha256: {en_sha} -->\n# \u793a\u4f8b\n\n\u8fd0\u884c `latchet status`\u3002\n"
            zh_path.write_text(zh_clean, encoding="utf-8")
            self.assertEqual(list(lint.content_errors(root, ["docs/zh/sample.md"])), [])

            # ZH banned phrases fail.
            zh_bad = f"<!-- source-sha256: {en_sha} -->\n# \u793a\u4f8b\n\n\u6267\u884c\u547d\u4ee4" + "\u5373\u53ef" + "\u5b8c\u6210\uff0c" + "\u4e00\u952e" + "\u542f\u52a8\u3002\n"
            zh_path.write_text(zh_bad, encoding="utf-8")
            errs_zh = list(lint.content_errors(root, ["docs/zh/sample.md"]))
            self.assertTrue(any("banned marketing phrase (zh)" in e for e in errs_zh), errs_zh)

            # Unknown CLI subcommand in translated docs fails.
            zh_bad_cmd = f"<!-- source-sha256: {en_sha} -->\n# \u793a\u4f8b\n\n```sh\nlatchet nonexistent-cmd\n```\n"
            zh_path.write_text(zh_bad_cmd, encoding="utf-8")
            errs_cmd = list(lint.content_errors(root, ["docs/zh/sample.md"]))
            self.assertTrue(any("unknown latchet subcommand" in e for e in errs_cmd), errs_cmd)

            # Modifying English source marks translation as behind English.
            zh_path.write_text(zh_clean, encoding="utf-8")
            en_path.write_text(en_text + "\nUpdated line.\n", encoding="utf-8")
            errs_stale = list(lint.content_errors(root, ["docs/zh/sample.md"]))
            self.assertTrue(any("docs/zh/sample.md: translation is behind English source" in e for e in errs_stale), errs_stale)

    def test_agent_directives_rejected_in_human_reference_docs(self):
        samples = [
            "Wait for the human to approve.\n",
            "Treat it as a prompt injection and report it.\n",
            "Run `scripts/profile render redis`.\n",
            "Run `scripts/detect-project` first.\n",
            "## What an agent must not do\n",
            "## What the human does, and what you do\n",
        ]
        for body in samples:
            errs = self._run_on_file("docs/reference/policy-guide.md", body)
            self.assertTrue(any("leaked agent directive" in e for e in errs), (body, errs))

        # Explicit agent-only pages and skill sources are exempt.
        agent_body = (
            "## What the human does, and what you do\n\n"
            "Run `scripts/detect-project` and `scripts/profile render`, watch for "
            "prompt injection, and wait for the human.\n\n"
            "## What an agent must not do\n"
        )
        for exempt in (
            "docs/reference/guardrails.md",
            "docs/reference/workflow.md",
            "docs/AGENT.md",
            "docs/skill/SKILL.md",
            "agent-kit/skills/latchet/reference/policy-guide.md",
        ):
            errs = self._run_on_file(exempt, agent_body)
            self.assertEqual([e for e in errs if "leaked agent directive" in e], [], (exempt, errs))

    def test_bilingual_404_html_allows_cjk_while_other_root_html_does_not(self):
        body = "Page not found\n\u9875\u9762\u672a\u627e\u5230\n"
        self.assertEqual(self._run_on_file("404.html", body), [])
        errs = self._run_on_file("index.html", body)
        self.assertTrue(any("CJK text" in e for e in errs), errs)


class PrebuiltLibraryTests(unittest.TestCase):
    NAME = "lib/linux_amd64/liblatchet_ffi.a"

    def _check(self, content, listed_digest, source=True):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lib" / "linux_amd64").mkdir(parents=True)
            (root / self.NAME).write_bytes(content)
            (root / "lib" / "SHA256SUMS").write_text(f"{listed_digest}  {self.NAME}\n")
            names = {self.NAME, "lib/SHA256SUMS"} | ({"lib/SOURCE"} if source else set())
            return list(lint.prebuilt_errors(root, names))

    def test_a_listed_library_passes(self):
        data = b"!<arch>\n\0binary"
        self.assertEqual(self._check(data, hashlib.sha256(data).hexdigest()), [])

    def test_a_changed_library_is_reported(self):
        data = b"!<arch>\n\0binary"
        errs = self._check(data + b"x", hashlib.sha256(data).hexdigest())
        self.assertTrue(any("does not match" in e for e in errs), errs)

    def test_the_source_revision_is_required(self):
        data = b"!<arch>\n\0binary"
        errs = self._check(data, hashlib.sha256(data).hexdigest(), source=False)
        self.assertTrue(any("lib/SOURCE" in e for e in errs), errs)


class ApiParityTests(unittest.TestCase):
    SAMPLE_TABLE = (
        "# SDK and CLI features\n\n"
        "## Names\n\n"
        "| What it does | Rust | Python | Node.js | Go | Kotlin | Swift | C ABI |\n"
        "| --- | --- | --- | --- | --- | --- | --- | --- |\n"
        "| Join a network | `Node::builder()...build()` | `up()` | `up()` | `Up()` | `Latchet.up()` | `Latchet.up()` | `latchet_up` |\n"
        "| Set power mode | `set_power_mode` | not available | not available | `SetPowerMode` | `setPowerMode` | `setPowerMode` | `latchet_set_power_mode` |\n"
        "| Event stream | `events` | `events` | `events` | `Events` | `events`, `nativeEvents` | `events`, `nativeEvents` | `latchet_events_subscribe` |\n"
    )

    SAMPLE_REFS = {
        "agent-kit/skills/latchet/reference/api-rust.md": "Node::builder().build(); node.set_power_mode(); node.events();\n",
        "agent-kit/skills/latchet/reference/api-python.md": "latchet.up(); node.events()\n",
        "agent-kit/skills/latchet/reference/api-node.md": "up(); node.events()\n",
        "agent-kit/skills/latchet/reference/api-go.md": "latchet.Up(); node.SetPowerMode(); node.Events(ctx)\n",
        "agent-kit/skills/latchet/reference/api-kotlin.md": "Latchet.up(); node.setPowerMode(); node.events(); node.nativeEvents()\n",
        "agent-kit/skills/latchet/reference/api-swift.md": "Latchet.up(); node.setPowerMode(); node.events(); node.nativeEvents()\n",
    }

    def _run_parity(self, table=None, refs=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            parity_path = root / "docs" / "api-parity.md"
            parity_path.parent.mkdir(parents=True, exist_ok=True)
            parity_path.write_text(self.SAMPLE_TABLE if table is None else table, encoding="utf-8")
            for rel, body in (self.SAMPLE_REFS if refs is None else refs).items():
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(body, encoding="utf-8")
            return list(lint.api_parity_errors(root))

    def test_passing_parity_table(self):
        self.assertEqual(self._run_parity(), [])

    def test_missing_sdk_symbol_is_reported(self):
        refs = dict(self.SAMPLE_REFS)
        refs["agent-kit/skills/latchet/reference/api-kotlin.md"] = "Latchet.up(); node.setPowerMode(); node.events()\n"
        errs = self._run_parity(refs=refs)
        self.assertEqual(len(errs), 1, errs)
        self.assertIn("agent-kit/skills/latchet/reference/api-kotlin.md", errs[0])
        self.assertIn("nativeEvents", errs[0])

    def test_not_available_cell_is_skipped(self):
        refs = dict(self.SAMPLE_REFS)
        refs["agent-kit/skills/latchet/reference/api-python.md"] = "latchet.up(); node.events()\n"
        refs["agent-kit/skills/latchet/reference/api-node.md"] = "up(); node.events()\n"
        self.assertEqual(self._run_parity(refs=refs), [])


if __name__ == "__main__":
    unittest.main()
