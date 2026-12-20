#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the install guides offline with Docker Compose and npm: python3 scripts/test-install-examples.py."""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
GUIDES = (ROOT / "docs", ROOT / "docs/zh")


class InstallExamples(unittest.TestCase):
    def test_compose_projects(self):
        for guide in GUIDES:
            page = guide / "operator/install.md"
            projects = re.findall(r"~~~yaml\n(services:.*?)\n~~~", page.read_text(), re.S)
            self.assertTrue(projects, page)
            for number, project in enumerate(projects, 1):
                with self.subTest(page=page, example=number):
                    subprocess.run(
                        ["docker", "compose", "--env-file", os.devnull, "-p", "latchet-doc", "-f", "-", "config", "--quiet"],
                        input=project, text=True, check=True, env={"PATH": os.environ["PATH"]},
                    )

    def test_node_source_install(self):
        for guide in GUIDES:
            page = guide / "reference/install-sdk.md"
            row = next(line for line in page.read_text().splitlines() if line.startswith("| Node.js |"))
            package = re.search(r"`npm install ([^`]+)`", row)[1]
            with self.subTest(page=page), tempfile.TemporaryDirectory() as directory:
                project = Path(directory)
                (project / "bindings").symlink_to(ROOT / "bindings", target_is_directory=True)
                (project / "package.json").write_text("{}")
                subprocess.run(
                    ["npm", "install", "--offline", "--ignore-scripts", "--no-audit", package],
                    cwd=project, env={**os.environ, "GIT_ALLOW_PROTOCOL": ""}, check=True,
                )
                self.assertTrue((project / "node_modules/latchet").samefile(ROOT / "bindings/node"))


if __name__ == "__main__":
    unittest.main()
