"""Tests for v4 admission (admission.py) and the buffered asynchronous simulator (async_sim.py).

Run:  python bflmec_pq/tests/test_admission.py
No GPU/torch needed: the simulator is driven by a small numpy "trainer".
"""
import math
import multiprocessing as mp
import os
import sys
import tempfile
import threading
import unittest

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from admission import (POLICIES, Envelope, Gateway, LedgerStore, MemoryStore, MiniLedger,  # noqa: E402
                       SQLiteStore, make_context, sign_envelope)
from async_sim import ATTACK_KINDS, SimConfig, Simulator, make_trace, run_summary  # noqa: E402
from pq_auth import KeyRegistry, state_digest  # noqa: E402

SHAPES = {"w": (40, 30), "b": (30,)}


def params(seed):
    r = np.random.default_rng(seed)
    return {k: r.standard_normal(s).astype(np.float32) for k, s in SHAPES.items()}


def env_for(key_i, job="jobA", version=1):
    return Envelope(job, f"client{key_i}", version, b"\1" * 32, bytes([key_i % 256]) * 32, b"")


class _NullPayloads(dict):
    def pop(self, k, d=None):
        return None


# ---------------------------------------------------------------------------- stores
def _sqlite_worker(path, n, out):
    s = SQLiteStore(path, payloads=_NullPayloads())
    out.put(sum(s.try_admit(env_for(i), None, "gw", 0, dedup=True)[0] for i in range(n)))
    s.close()


def _memory_worker(n, out):
    s = MemoryStore("local")
    out.put(sum(s.try_admit(env_for(i), None, "gw", 0, dedup=True)[0] for i in range(n)))


def _claim_worker(path, out):
    s = SQLiteStore(path, payloads=_NullPayloads())
    out.put([r["client"] for r, _ in s.claim_ready(1)])
    s.close()


class TestStores(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "adm.db")

    def test_sqlite_exactly_once_across_processes(self):
        """Two gateway processes admit the same 200 updates concurrently -> 200 admissions total."""
        SQLiteStore(self.path).close()
        q = mp.Queue()
        procs = [mp.Process(target=_sqlite_worker, args=(self.path, 200, q)) for _ in range(2)]
        [p.start() for p in procs]
        [p.join() for p in procs]
        self.assertEqual(q.get() + q.get(), 200)

    def test_local_memory_admits_twice_across_processes(self):
        q = mp.Queue()
        procs = [mp.Process(target=_memory_worker, args=(200, q)) for _ in range(2)]
        [p.start() for p in procs]
        [p.join() for p in procs]
        self.assertEqual(q.get() + q.get(), 400)

    def test_shared_memory_threads_exactly_once(self):
        s = MemoryStore("shared_mem")
        res = []
        ths = [threading.Thread(target=lambda: res.append(s.try_admit(env_for(1), None, "g", 0, True)[0]))
               for _ in range(16)]
        [t.start() for t in ths]
        [t.join() for t in ths]
        self.assertEqual(sum(res), 1)

    def test_idempotent_claim_by_two_aggregators(self):
        s = SQLiteStore(self.path, payloads=_NullPayloads())
        for i in range(100):
            s.try_admit(env_for(i), None, "gw", 0, True)
        s.close()
        q = mp.Queue()
        procs = [mp.Process(target=_claim_worker, args=(self.path, q)) for _ in range(2)]
        [p.start() for p in procs]
        [p.join() for p in procs]
        a, b = q.get(), q.get()
        self.assertEqual(len(a) + len(b), 100)
        self.assertFalse(set(a) & set(b))

    def test_restart_semantics(self):
        m = MemoryStore("local")
        self.assertTrue(m.try_admit(env_for(1), 1, "g", 0, True)[0])
        self.assertEqual(m.restart(), 1)                           # pending payload lost
        self.assertTrue(m.try_admit(env_for(1), 1, "g", 0, True)[0])  # state lost -> re-admitted
        s = SQLiteStore(self.path)
        self.assertTrue(s.try_admit(env_for(1), 1, "g", 0, True)[0])
        self.assertEqual(s.restart(), 0)
        self.assertEqual(s.try_admit(env_for(1), 1, "g", 0, True), (False, "duplicate"))
        self.assertEqual(s.count_ready(), 1)
        claimed = s.claim_ready(2)
        self.assertEqual(len(claimed), 1)
        self.assertEqual(s.claim_ready(3), [])                    # never claimed twice
        s.close()

    def test_no_dedup_mode_allows_copies(self):
        s = SQLiteStore(self.path)
        self.assertTrue(s.try_admit(env_for(1), 1, "g", 0, False)[0])
        self.assertTrue(s.try_admit(env_for(1), 1, "g", 0, False)[0])
        s.close()

    def test_ledger_store(self):
        led = MiniLedger(difficulty=2)
        s = LedgerStore(led)
        self.assertTrue(s.try_admit(env_for(1), 1, "g", 0, True)[0])
        self.assertEqual(s.try_admit(env_for(1), 1, "g", 0, True), (False, "duplicate"))  # mempool
        self.assertEqual(s.count_ready(), 0)                      # not final yet
        res = s.end_tick(0)
        self.assertEqual(len(res["finality"]), 1)
        self.assertEqual(s.count_ready(), 1)
        self.assertTrue(s.try_admit(env_for(2), 2, "g", 1, True)[0])
        self.assertEqual(s.restart(), 1)                          # unmined admission lost
        self.assertEqual(s.try_admit(env_for(1), 1, "g", 1, True), (False, "duplicate"))  # mined survives
        self.assertTrue(s.try_admit(env_for(2), 2, "g", 1, True)[0])
        self.assertTrue(led.verify())
        led.chain[1]["txs"][0]["client"] = "evil"
        self.assertFalse(led.verify())

    def test_prune_bounds_state(self):
        m = MemoryStore("local")
        for v in range(10):
            m.try_admit(env_for(1, version=v), 1, "g", 0, True)
        m.prune(7)
        self.assertEqual(m.state_size(), 3)


# ---------------------------------------------------------------------------- gateway
class TestGateway(unittest.TestCase):
    def setUp(self):
        self.reg = KeyRegistry("ML-DSA-44")
        self.sk = {c: self.reg.enroll(c) for c in ("c0", "c1")}
        self.hist = {0: b"\0" * 32, 1: b"\1" * 32, 2: b"\2" * 32}
        self.p = params(0)

    def gw(self, policy, tau=1):
        return Gateway("g", self.reg.scheme, self.reg.public_keys, POLICIES[policy], MemoryStore(),
                       "jobA", tau, self.hist)

    def sign(self, policy, client="c0", version=2, base=None, job="jobA", owner=None, p=None):
        return sign_envelope(self.reg.scheme, self.sk[owner or client], POLICIES[policy], job, client,
                             version, base if base is not None else self.hist[version], p or self.p)

    def test_context_limits(self):
        self.assertLessEqual(len(make_context("j" * 32, "c" * 64, 2**63, b"\0" * 32)), 255)
        for bad in (("j" * 33, "c", 1, None), ("j", "c" * 65, 1, None), ("j", "c", -1, None), ("j", "c", 1, b"x")):
            with self.assertRaises(ValueError):
                make_context(*bad)

    def test_honest_accepted_by_all(self):
        for pol in POLICIES:
            self.assertEqual(self.gw(pol).receive(self.sign(pol), self.p, 0, 2)[:2], (True, "ok"), pol)

    def test_fork_only_base_binding_rejects(self):
        fork = b"\x09" * 32                                       # different snapshot, same version number
        self.assertTrue(self.gw("meta_dup").receive(self.sign("meta_dup", base=fork), self.p, 0, 2)[0])
        self.assertEqual(self.gw("meta_base").receive(self.sign("meta_base", base=fork), self.p, 0, 2)[1],
                         "unknown_base_model")

    def test_cross_job_and_relabel(self):
        for pol in ("meta_dup", "meta_base"):
            e = self.sign(pol, job="jobB").replace(job_id="jobA")
            self.assertEqual(self.gw(pol).receive(e, self.p, 0, 2)[1], "bad_signature")
            e = self.sign(pol, version=1).replace(version=2, base_hash=self.hist[2])
            self.assertEqual(self.gw(pol).receive(e, self.p, 0, 2)[1], "bad_signature")
        e = self.sign("digest_only", job="jobB").replace(job_id="jobA", version=0)
        self.assertTrue(self.gw("digest_only").receive(e, self.p, 0, 2)[0])

    def test_window_wrongjob_impersonation_tamper(self):
        g = self.gw("meta_base", tau=1)
        self.assertEqual(g.receive(self.sign("meta_base", version=0), self.p, 0, 2)[1], "stale_beyond_tau")
        self.assertEqual(g.receive(self.sign("meta_base", job="jobB"), self.p, 0, 2)[1], "wrong_job")
        self.assertEqual(g.receive(self.sign("meta_base", client="c1", owner="c0"), self.p, 0, 2)[1], "bad_signature")
        self.assertEqual(g.receive(self.sign("meta_base"), params(9), 0, 2)[1], "digest_mismatch")
        self.assertEqual(g.receive(self.sign("meta_base", version=2), self.p, 0, 1)[1], "future_version")

    def test_forged_submission_cannot_squat_slot(self):
        g = self.gw("meta_base")
        good = self.sign("meta_base")
        forged = good.replace(signature=bytes(len(good.signature)))
        self.assertEqual(g.receive(forged, self.p, 0, 2)[1], "bad_signature")
        self.assertEqual(g.receive(good, self.p, 0, 2)[:2], (True, "ok"))


# ---------------------------------------------------------------------------- simulator
def fake_train(glob, client):
    seed = (abs(hash(client)) + int(1e6 * float(np.abs(glob["b"]).sum()))) % (2**32)
    r = np.random.default_rng(seed)
    return {k: (v + 0.01 * r.standard_normal(v.shape)).astype(np.float32) for k, v in glob.items()}


METHODS = [("none", "local"), ("digest_only", "local"), ("meta_dup", "local"), ("meta_base", "local"),
           ("meta_base", "shared_mem"), ("meta_base", "sqlite"), ("meta_base", "ledger")]


def run_all(cfg):
    trace = make_trace(cfg)
    out = {}
    for pol, st in METHODS:
        sim = Simulator(cfg, "ML-DSA-44", pol, st, fake_train, lambda g: float(np.abs(g["w"]).mean()),
                        params(1), params(2), trace=trace)
        sub, agg, meta = sim.run()
        out[f"{pol}/{st}"] = (run_summary(sub, agg, meta), sub, agg, meta, sim.ledger)
    return out


class TestSimulator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = SimConfig(n_clients=40, clients_per_tick=6, ticks=24, buffer_k=5, tau=2, max_delay=2,
                            multi_gateway_prob=0.3, restart_ticks=(9, 16), retry_window=2,
                            attack_prob=0.6, cooldown=3, ledger_difficulty=2, seed=3)
        cls.res = run_all(cls.cfg)

    def acc(self, m, kind):
        return self.res[m][0][f"accept_{kind}"]

    def test_trace_is_method_independent(self):
        self.assertEqual(make_trace(self.cfg), make_trace(self.cfg))
        n = {m: self.res[m][0]["n_honest"] + self.res[m][0]["n_honest_late"] for m in self.res}
        self.assertEqual(len(set(n.values())), 1)

    def test_every_kind_exercised(self):
        s = self.res["meta_base/sqlite"][0]
        for k in ("honest", "honest_late", "multi_copy", "retry") + ATTACK_KINDS:
            self.assertGreater(s[f"n_{k}"], 0, k)

    def test_attack_matrix(self):
        exp = {  # kind: {method: expected acceptance}
            "tamper": dict.fromkeys(self.res, 0.0) | {"none/local": 1.0},
            "impersonation": dict.fromkeys(self.res, 0.0) | {"none/local": 1.0},
            "replay_dup": dict.fromkeys(self.res, 0.0) | {"none/local": 1.0, "digest_only/local": 1.0},
            "replay_old": dict.fromkeys(self.res, 0.0) | {"none/local": 1.0, "digest_only/local": 1.0},
            "replay_in_window": dict.fromkeys(self.res, 0.0) | {"none/local": 1.0, "digest_only/local": 1.0},
            "relabel": dict.fromkeys(self.res, 0.0) | {"none/local": 1.0, "digest_only/local": 1.0},
            "cross_job": dict.fromkeys(self.res, 0.0) | {"none/local": 1.0, "digest_only/local": 1.0},
            "fork": dict.fromkeys(self.res, 0.0) | {"none/local": 1.0, "digest_only/local": 1.0,
                                                    "meta_dup/local": 1.0},
        }
        volatile = {"meta_dup/local", "meta_base/local", "meta_base/shared_mem"}
        for kind, per in exp.items():
            for m, v in per.items():
                if math.isnan(self.acc(m, kind)):
                    continue          # this kind did not occur for this seed
                if kind in ("replay_dup", "replay_in_window") and m in volatile:
                    continue          # checked in test_volatile_replays_are_explained
                self.assertEqual(self.acc(m, kind), v, (kind, m))

    def test_volatile_replays_are_explained(self):
        """Non-durable stores may re-admit a replay only if (a) the state that saw the original was lost
        by a restart in between, or (b) the store is per-gateway and the replay reached a gateway that
        never admitted the original. Shared durable stores never do (test_attack_matrix)."""
        restarts, g0 = self.cfg.restart_ticks, self.cfg.gateways[0]
        n_explained = 0
        for m in ("meta_dup/local", "meta_base/local", "meta_base/shared_mem"):
            sub = self.res[m][1]
            for r in sub:
                if r["kind"] in ("replay_dup", "replay_in_window") and r["accepted"]:
                    origs = [o for o in sub if o["update_id"] == r["update_id"] and o["accepted"]
                             and o["kind"] in ("honest", "honest_late", "multi_copy") and o["tick"] <= r["tick"]]
                    self.assertTrue(origs, (m, r["tick"]))
                    lost = any(o["tick"] < rt <= r["tick"] and (o["gateway"] == g0 or m.endswith("shared_mem"))
                               for o in origs for rt in restarts)
                    other_gw = m.endswith("/local") and all(o["gateway"] != r["gateway"] for o in origs)
                    self.assertTrue(lost or other_gw, (m, r["kind"], r["tick"], r["gateway"]))
                    n_explained += 1
        if self.cfg.seed == 3:                   # the default seed exercises the restart case
            self.assertGreater(n_explained, 0)

    def test_honest_submissions(self):
        for m, (s, sub, _, _, _) in self.res.items():
            self.assertEqual(self.acc(m, "honest"), 1.0, m)
            self.assertEqual(self.acc(m, "honest_late"), 1.0, m)          # max_delay <= tau
            self.assertEqual(s["honest_policy_rejections"], 0, m)

    def test_duplicates_multi_gateway_and_restart(self):
        r = {m: v[0] for m, v in self.res.items()}
        for m in ("digest_only/local", "meta_dup/local", "meta_base/local"):
            self.assertEqual(r[m]["accept_multi_copy"], 1.0, m)
            self.assertGreater(r[m]["duplicate_inclusions"], 0, m)
        for m in ("meta_base/shared_mem", "meta_base/sqlite", "meta_base/ledger"):
            self.assertEqual(r[m]["accept_multi_copy"], 0.0, m)
        self.assertGreater(r["meta_base/shared_mem"]["accept_retry"], 0.0)   # state lost on restart
        for m in ("meta_base/sqlite", "meta_base/ledger"):
            self.assertEqual(r[m]["accept_retry"], 0.0, m)
            self.assertEqual(r[m]["duplicate_admissions"], 0, m)
            self.assertEqual(r[m]["duplicate_inclusions"], 0, m)
            self.assertEqual(r[m]["malicious_included"], 0, m)
            self.assertEqual(r[m]["lost_on_restart"], 0, m)

    def test_ledger_lists_exactly_the_included_updates(self):
        from collections import Counter
        for m, (_, sub, agg, meta, ledger) in self.res.items():
            self.assertTrue(meta["ledger_valid"], m)
            on_chain = Counter((tx["update_id"], tx["version"]) for b in ledger.chain if b["kind"] == "aggregation"
                               for tx in b["txs"] if "update_id" in tx)
            included = Counter((r["update_id"], r["version"]) for r in sub if r["included_version"] is not None)
            self.assertEqual(on_chain, included, m)
            self.assertEqual(sum(on_chain.values()), int(sum(a["n_included"] for a in agg)), m)

    def test_late_inclusion_and_accuracy_metric(self):
        for m, (s, *_ ) in self.res.items():
            self.assertTrue(0.0 <= s["late_included_rate"] <= 1.0, m)
            self.assertFalse(math.isnan(s["final_acc"]), m)
            self.assertGreater(s["n_fedavg"], 0, m)

    def test_tau_zero_rejects_late(self):
        cfg = SimConfig(n_clients=30, clients_per_tick=5, ticks=12, buffer_k=4, tau=0, max_delay=2,
                        slow_late_prob=0.9, cooldown=3, ledger_difficulty=2, seed=5)
        sub, agg, meta = Simulator(cfg, "ML-DSA-44", "meta_base", "sqlite", fake_train, None,
                                   params(1), trace=make_trace(cfg)).run()
        late = [r for r in sub if r["kind"] == "honest_late" and r["version_lag"] > 0]
        self.assertTrue(late)
        self.assertTrue(all(r["reason"] == "stale_beyond_tau" for r in late))


if __name__ == "__main__":
    mp.set_start_method("spawn" if os.name == "nt" else "fork", force=True)
    unittest.main(verbosity=2)
