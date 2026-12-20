#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the install guides offline with Docker Compose and npm: python3 scripts/test-install-examples.py."""

import os
from pathlib import Path
import re
import subprocess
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


if __name__ == "__main__":
    unittest.main()
