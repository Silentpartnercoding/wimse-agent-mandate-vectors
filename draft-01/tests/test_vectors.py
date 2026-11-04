"""Run check.py on the committed -01 vectors and confirm generate.py reproduces them byte for byte.

Usage: python -m unittest discover -s tests
"""

import filecmp
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GENERATED = ["cases", "profile-provisional", "trust-anchors.json", "anchors-ref.json"]


def compare_trees(a, b):
    """Return a list of relative paths that differ or exist on one side only."""
    out = []
    cmp = filecmp.dircmp(a, b)
    out += [os.path.join(a, n) for n in cmp.left_only + cmp.right_only]
    for name in cmp.common_files:
        pa, pb = os.path.join(a, name), os.path.join(b, name)
        with open(pa, "rb") as fa, open(pb, "rb") as fb:
            if fa.read() != fb.read():
                out.append(pa)
    for name in cmp.common_dirs:
        out += compare_trees(os.path.join(a, name), os.path.join(b, name))
    return out


class VectorTests(unittest.TestCase):
    def test_check_passes(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "check.py"), ROOT],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_regeneration_is_byte_identical(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run([sys.executable, os.path.join(ROOT, "generate.py"), tmp],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            for name in GENERATED:
                a, b = os.path.join(ROOT, name), os.path.join(tmp, name)
                if os.path.isdir(a):
                    self.assertEqual(compare_trees(a, b), [], name)
                else:
                    with open(a, "rb") as fa, open(b, "rb") as fb:
                        self.assertEqual(fa.read(), fb.read(), name)
            self.assertEqual(sorted(os.listdir(tmp)), sorted(GENERATED))

    def test_generated_check_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, os.path.join(ROOT, "generate.py"), tmp], check=True,
                           capture_output=True)
            r = subprocess.run([sys.executable, os.path.join(ROOT, "check.py"), tmp],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_leaf_only_accepts_what_full_chain_rejects(self):
        # Cases with check-coverage.json: full-chain validation gives invalid,
        # the non-normative leaf-only receiver accepts.
        sys.path.insert(0, ROOT)
        import check
        cases = os.path.join(ROOT, "cases")
        found = 0
        for name in sorted(os.listdir(cases)):
            cdir = os.path.join(cases, name)
            if not os.path.exists(os.path.join(cdir, "check-coverage.json")):
                continue
            found += 1
            result = check.validate(ROOT, cdir)[0]
            with open(os.path.join(cdir, "expected-result.json")) as f:
                self.assertEqual(result["outcome"], json.load(f)["outcome"], name)
            self.assertEqual(result["outcome"], "invalid", name)
            self.assertEqual(check.leaf_only(ROOT, cdir)[:2], ("accept", []), name)
        self.assertEqual(found, 4)


if __name__ == "__main__":
    unittest.main()
