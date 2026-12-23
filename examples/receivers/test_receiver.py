"""Checks receiver.py against vectors.json: python -m unittest discover examples/receivers"""

import json
import pathlib
import unittest

from receiver import verify

VECTORS = json.loads(pathlib.Path(__file__).with_name("vectors.json").read_text(encoding="utf-8"))


class Vectors(unittest.TestCase):
    def test_every_vector(self) -> None:
        self.assertGreater(len(VECTORS["cases"]), 10)
        for case in VECTORS["cases"]:
            with self.subTest(case["name"]):
                got = verify(VECTORS["secret"], case["header"], case["body"].encode(), VECTORS["now"])
                self.assertIs(got, case["valid"])


if __name__ == "__main__":
    unittest.main()
