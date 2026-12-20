#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run the hosted API examples with a local curl substitute: python3 scripts/test-api-examples.py."""

from pathlib import Path
import subprocess
import tempfile
import unittest


class ApiExamples(unittest.TestCase):
    def test_authorization_stays_out_of_arguments(self):
        reference = Path(__file__).resolve().parents[1] / "agent-kit/skills/latchet/reference"
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "latchet-policy.json").write_text("{}")
            for page in reference.glob("*.md"):
                for block in page.read_text().split("```")[1::2]:
                    if not block.startswith("sh\n") or "LATCHET_API_TOKEN" not in block:
                        continue
                    with self.subTest(page=page.name):
                        subprocess.run(["sh", "-ec", """
                            LATCHET_API_TOKEN=example-token
                            curl() {
                                case "$*" in *"$LATCHET_API_TOKEN"*) exit 1 ;; esac
                                while [ "$1" != "-H" ]; do shift; done
                                test "$2" = @-
                                read -r header
                                test "$header" = "Authorization: Bearer $LATCHET_API_TOKEN"
                            }
                        """ + block[3:]], cwd=directory, stdin=subprocess.DEVNULL, check=True)


if __name__ == "__main__":
    unittest.main()
