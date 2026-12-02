import os
import sys
import unittest

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from attacks import SCENARIOS, run_suite, summarise  # noqa: E402
from pq_auth import (SCHEMES, KeyRegistry, SignedUpdate, UpdateVerifier,  # noqa: E402
                     make_context, sign_update, state_digest)

EXPECTED = {  # scenario: (legacy, hash_only, proposed) acceptance
    "honest_fresh": (1, 1, 1),
    "honest_stale_within_tau": (1, 1, 1),
    "tamper_hidden_by_str": (1, 0, 0),
    "tamper_visible": (0, 0, 0),
    "impersonation": (1, 0, 0),
    "replay_same_round": (1, 1, 0),
    "replay_old_round": (1, 1, 0),
    "replay_relabelled": (1, 1, 0),
}


class TestDigest(unittest.TestCase):
    def test_every_element_matters(self):
        p = {"w": np.zeros((2000,), np.float32)}
        q = {"w": p["w"].copy()}
        q["w"][1000] = 1.0
        self.assertEqual(str(p), str(q))                   # str() cannot see it
        self.assertNotEqual(state_digest(p), state_digest(q))

    def test_key_order_independent_and_shape_bound(self):
        a = {"x": np.arange(6, dtype=np.float32), "y": np.ones(2, np.float32)}
        b = {"y": a["y"], "x": a["x"]}
        self.assertEqual(state_digest(a), state_digest(b))
        c = {"x": a["x"].reshape(2, 3), "y": a["y"]}
        self.assertNotEqual(state_digest(a), state_digest(c))

    def test_dtype_bound(self):
        a = {"x": np.zeros(4, np.float32)}
        b = {"x": np.zeros(2, np.float64)}                 # same byte count, different dtype
        self.assertNotEqual(state_digest(a), state_digest(b))


class TestContext(unittest.TestCase):
    def test_context_length_within_fips_limit(self):
        ctx = make_context("c" * 64, 2**63, b"\0" * 32)
        self.assertLessEqual(len(ctx), 255)

    def test_bad_inputs(self):
        with self.assertRaises(ValueError):
            make_context("c" * 65, 1, b"\0" * 32)
        with self.assertRaises(ValueError):
            make_context("c", 1, b"\0" * 31)


class TestVerifierEdgeCases(unittest.TestCase):
    def setUp(self):
        self.reg = KeyRegistry("ML-DSA-44")
        self.sk = self.reg.enroll("c0")
        self.v = UpdateVerifier(self.reg, tau=1)
        self.g = {r: os.urandom(32) for r in range(4)}
        for r, h in self.g.items():
            self.v.set_global(r, h)
        self.p = {"w": np.ones(10, np.float32)}

    def sign(self, r, base=None):
        return sign_update(self.reg.scheme, self.sk, "c0", r, base or self.g[r], self.p)

    def test_window_boundaries(self):
        self.assertEqual(self.v.verify(self.sign(3), self.p, 3), (True, "ok"))
        self.assertEqual(self.v.verify(self.sign(2), self.p, 3), (True, "ok"))      # r = cur - tau
        self.assertEqual(self.v.verify(self.sign(1), self.p, 3)[1], "stale_beyond_tau")

    def test_future_round_and_unknown_base(self):
        upd = SignedUpdate("c0", 5, os.urandom(32), state_digest(self.p), b"x")
        self.assertEqual(self.v.verify(upd, self.p, 3)[1], "future_round")
        self.assertEqual(self.v.verify(self.sign(3, os.urandom(32)), self.p, 3)[1], "unknown_base_model")

    def test_unregistered_and_duplicate_enroll(self):
        upd = SignedUpdate("ghost", 3, self.g[3], state_digest(self.p), b"x")
        self.assertEqual(self.v.verify(upd, self.p, 3)[1], "unregistered_client")
        with self.assertRaises(ValueError):
            self.reg.enroll("c0")

    def test_rejected_update_does_not_poison_cache(self):
        good = self.sign(3)
        forged = SignedUpdate("c0", 3, self.g[3], good.digest, bytes(len(good.signature)))
        self.assertEqual(self.v.verify(forged, self.p, 3)[1], "bad_signature")
        self.assertEqual(self.v.verify(good, self.p, 3), (True, "ok"))

    def test_cache_pruned_outside_window(self):
        self.assertTrue(self.v.verify(self.sign(3), self.p, 3)[0])
        for r in range(4, 8):
            self.v.set_global(r, os.urandom(32))
        self.assertTrue(all(k[1] >= 7 - 1 for k in self.v.accepted))

    def test_negative_tau(self):
        with self.assertRaises(ValueError):
            UpdateVerifier(self.reg, tau=-1)


class TestAttackMatrix(unittest.TestCase):
    def test_all_schemes(self):
        for scheme in SCHEMES:
            with self.subTest(scheme=scheme):
                rows = run_suite(scheme, trials=2, tau=2)
                for r in summarise(rows):
                    exp = EXPECTED[r["scenario"]]
                    got = (r["legacy"], r["hash_only"], r["proposed"])
                    self.assertEqual(got, tuple(float(x) for x in exp), r)
                hidden = [r for r in rows if r["scenario"] == "tamper_hidden_by_str"]
                self.assertTrue(all(r["str_identical"] for r in hidden))
        self.assertEqual(set(EXPECTED), set(SCENARIOS))


if __name__ == "__main__":
    unittest.main(verbosity=2)
