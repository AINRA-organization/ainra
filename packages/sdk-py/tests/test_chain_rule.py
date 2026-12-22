# SPDX-License-Identifier: Apache-2.0 OR MIT
"""D-131: a gate built from a signed directory asks a chain for its parties' passports where the registrar binds its
chains (D-113). Up to 0.10.2 the field was dropped while the directory was read. The five questions are gate vectors
g54 to g58 of the main line; on the 0.10 line they stand beside this test, and the published corpus is unchanged."""

import json
import unittest
from pathlib import Path

from test_gate_corpus import run_gate_vector

DATA = Path(__file__).resolve().parent / "data"


class TestChainRule(unittest.TestCase):
    def test_every_question_gets_the_answer_of_the_main_line(self):
        files = sorted(DATA.glob("g5[4-8]-*.json"))
        self.assertEqual(len(files), 5)
        for path in files:
            v = json.loads(path.read_text())
            with self.subTest(v["name"]):
                self.assertEqual(run_gate_vector(v), v["expect"])


if __name__ == "__main__":
    unittest.main()
