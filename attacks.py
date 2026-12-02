"""Attack simulations comparing Legacy (original notebook), Hash-only (PQS-BFL style)
and the proposed context-bound scheme.

Every scenario returns whether the *verification step* accepts the submission.
The original notebook never rejects anything, so for Legacy "accepted" means
"the signature check would not even flag it".
"""

from __future__ import annotations

import copy
import os

import numpy as np

from pq_auth import (HashOnlyAuth, KeyRegistry, LegacyAuth, UpdateVerifier,
                     sign_update)

# Shapes of Mnist_CNN in Models.py (about 1.66 M parameters)
MNIST_CNN_SHAPES = {
    "conv1.weight": (32, 1, 5, 5), "conv1.bias": (32,),
    "conv2.weight": (64, 32, 5, 5), "conv2.bias": (64,),
    "fc1.weight": (512, 3136), "fc1.bias": (512,),
    "fc2.weight": (10, 512), "fc2.bias": (10,),
}

SCENARIOS = [
    "honest_fresh",
    "honest_stale_within_tau",
    "tamper_hidden_by_str",   # change a weight that str() truncates away
    "tamper_visible",         # change a weight that str() still prints
    "impersonation",
    "replay_same_round",
    "replay_old_round",       # old update resent with its original round label
    "replay_relabelled",      # old update resent, attacker rewrites the round label
]


def random_params(rng: np.random.Generator, shapes=MNIST_CNN_SHAPES) -> dict:
    return {k: rng.standard_normal(s).astype(np.float32) for k, s in shapes.items()}


def tamper(params: dict, hidden: bool) -> dict:
    p = copy.deepcopy(params)
    if hidden:
        p["fc1.weight"][256, 1500] += 10.0   # middle of a 1.6 M-element tensor -> '...' in str()
    else:
        p["fc2.bias"][0] += 10.0             # 10-element tensor, fully printed
    return p


def run_suite(scheme_name: str, trials: int = 5, tau: int = 2, n_clients: int = 6,
              seed: int = 0) -> list[dict]:
    rng = np.random.default_rng(seed)
    registry = KeyRegistry(scheme_name)
    sks = {f"client{i}": registry.enroll(f"client{i}") for i in range(n_clients)}
    attacker = f"client{n_clients - 1}"          # a registered but malicious client
    victim = "client0"

    legacy = LegacyAuth(scheme_name)
    hashonly = HashOnlyAuth(registry)

    rows = []
    for trial in range(trials):
        verifier = UpdateVerifier(registry, tau=tau)
        current = 10
        for r in range(current + 1):
            verifier.set_global(r, os.urandom(32))
        g = verifier.global_history
        old = current - tau - 3                   # outside the staleness window

        for sc in SCENARIOS:
            params = random_params(rng)
            res = {"scenario": sc, "trial": trial}

            if sc == "honest_fresh":
                upd = sign_update(registry.scheme, sks[victim], victim, current, g[current], params)
                res["proposed"] = verifier.verify(upd, params, current)
                res["hash_only"] = hashonly.verify(victim, params, *hashonly.sign(sks[victim], params))
                res["legacy"] = legacy.verify(params, legacy.sign(params))

            elif sc == "honest_stale_within_tau":
                r = current - tau
                upd = sign_update(registry.scheme, sks["client1"], "client1", r, g[r], params)
                res["proposed"] = verifier.verify(upd, params, current)
                res["hash_only"] = hashonly.verify("client1", params, *hashonly.sign(sks["client1"], params))
                res["legacy"] = legacy.verify(params, legacy.sign(params))

            elif sc.startswith("tamper"):
                hidden = sc == "tamper_hidden_by_str"
                bad = tamper(params, hidden)
                cid = "client2"
                upd = sign_update(registry.scheme, sks[cid], cid, current, g[current], params)
                res["proposed"] = verifier.verify(upd, bad, current)
                d, s = hashonly.sign(sks[cid], params)
                res["hash_only"] = hashonly.verify(cid, bad, d, s)
                res["legacy"] = legacy.verify(bad, legacy.sign(params))
                res["str_identical"] = str(bad) == str(params)

            elif sc == "impersonation":
                # attacker signs with ITS OWN key but claims to be the victim
                upd = sign_update(registry.scheme, sks[attacker], victim, current, g[current], params)
                res["proposed"] = verifier.verify(upd, params, current)
                d, s = hashonly.sign(sks[attacker], params)
                res["hash_only"] = hashonly.verify(victim, params, d, s)
                # legacy: every client holds the same shared secret key
                res["legacy"] = legacy.verify(params, legacy.sign(params))

            elif sc == "replay_same_round":
                cid = "client3"
                upd = sign_update(registry.scheme, sks[cid], cid, current, g[current], params)
                first = verifier.verify(upd, params, current)
                assert first[0], first
                res["proposed"] = verifier.verify(upd, params, current)   # second submission
                d, s = hashonly.sign(sks[cid], params)
                hashonly.verify(cid, params, d, s)
                res["hash_only"] = hashonly.verify(cid, params, d, s)
                sig = legacy.sign(params)
                legacy.verify(params, sig)
                res["legacy"] = legacy.verify(params, sig)

            elif sc in ("replay_old_round", "replay_relabelled"):
                cid = "client4"
                upd = sign_update(registry.scheme, sks[cid], cid, old, g[old], params)
                if sc == "replay_relabelled":
                    upd = type(upd)(cid, current, g[current], upd.digest, upd.signature)
                res["proposed"] = verifier.verify(upd, params, current)
                d, s = hashonly.sign(sks[cid], params)
                res["hash_only"] = hashonly.verify(cid, params, d, s)
                res["legacy"] = legacy.verify(params, legacy.sign(params))

            for m in ("proposed", "hash_only", "legacy"):
                ok, reason = res.pop(m)
                res[f"{m}_accepted"] = ok
                res[f"{m}_reason"] = reason
            rows.append(res)
    return rows


SHOULD_ACCEPT = {"honest_fresh", "honest_stale_within_tau"}


def summarise(rows: list[dict]) -> list[dict]:
    """Acceptance rate per scenario and method (1.0 = always accepted)."""
    out = []
    for sc in SCENARIOS:
        sub = [r for r in rows if r["scenario"] == sc]
        row = {"scenario": sc, "should_accept": sc in SHOULD_ACCEPT}
        for m in ("legacy", "hash_only", "proposed"):
            row[m] = float(np.mean([r[f"{m}_accepted"] for r in sub]))
        row["proposed_reason"] = sorted({r["proposed_reason"] for r in sub})
        out.append(row)
    return out
