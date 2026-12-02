"""Buffered asynchronous FL across edge gateways with post-quantum update admission (v4).

One *tick* = one scheduling step:
  1. scheduled admission-service restarts happen, and clients retry what they recently sent there
  2. submissions arriving in this tick are verified and admitted by their gateway
  3. stores close the tick (the ledger store mines its admission block)
  4. if >= buffer_k admitted updates are ready, they are claimed atomically, averaged (FedAvg),
     the model version increases, and a block listing exactly the included update IDs is mined
  5. selected clients download the current model, train, sign, and send; a submission trained in
     tick t arrives in tick t + 1 + delay

The arrival trace (who trains, delays, gateways, attacks, duplicates, restarts) depends only on the
seed and the config, so every method is evaluated on the same trace.
"""

from __future__ import annotations

import collections
import os
import random
import tempfile
from dataclasses import asdict, dataclass, field
from time import perf_counter, time

import numpy as np

from admission import (POLICIES, Gateway, LedgerStore, MemoryStore, MiniLedger, SQLiteStore,
                       sign_envelope)
from pq_auth import KeyRegistry, load_scheme, state_digest

ATTACK_KINDS = ("tamper", "impersonation", "replay_dup", "replay_old", "relabel", "cross_job", "fork")
HONEST_KINDS = ("honest", "honest_late", "multi_copy", "retry")
# runtime label: a scheduled replay_old/relabel for which no envelope older than the window exists yet
# (early in a run) is an in-window replay of an envelope already sent, and is logged as such
MALICIOUS_KINDS = ATTACK_KINDS + ("replay_in_window",)


@dataclass
class SimConfig:
    job_id: str = "jobA"
    n_clients: int = 100
    clients_per_tick: int = 10
    ticks: int = 30
    buffer_k: int = 10            # FedAvg when at least K admitted updates are ready
    tau: int = 2                  # accepted staleness in model versions
    gateways: tuple = ("gwA", "gwB")
    max_delay: int = 3            # a late update arrives 1..max_delay ticks later than normal
    slow_frac: float = 0.3        # fraction of clients that are often late
    slow_late_prob: float = 0.6
    fast_late_prob: float = 0.05
    multi_gateway_prob: float = 0.0   # an honest update is also sent to another gateway
    restart_ticks: tuple = ()     # admission service of gateways[0] restarts at these ticks
    retry_window: int = 2         # after a restart, clients resend what they sent there in the last N ticks
    attack_prob: float = 0.0      # per selected client
    attacks: tuple = ATTACK_KINDS
    cooldown: int = 2             # a client is not selected again for this many ticks
    ledger_difficulty: int = 4
    fork_rollback: int = 3        # a forked snapshot is the model of version v - fork_rollback relabelled v
    seed: int = 0


def make_trace(cfg: SimConfig) -> dict:
    """Method-independent schedule of client activity, delays, gateways, attacks and restarts."""
    rng = random.Random(10_007 * cfg.seed + 17)
    clients = [f"client{i}" for i in range(cfg.n_clients)]
    slow = set(rng.sample(clients, int(round(cfg.slow_frac * cfg.n_clients))))
    recent = collections.deque(maxlen=max(cfg.cooldown, 0))
    ticks = []
    for _t in range(1, cfg.ticks + 1):
        blocked = set().union(*recent) if recent else set()
        available = [c for c in clients if c not in blocked]
        chosen = rng.sample(available, min(cfg.clients_per_tick, len(available)))
        idle = [c for c in available if c not in chosen]
        events = []
        for c in chosen:
            p_late = cfg.slow_late_prob if c in slow else cfg.fast_late_prob
            delay = rng.randint(1, cfg.max_delay) if (cfg.max_delay > 0 and rng.random() < p_late) else 0
            gw = rng.choice(cfg.gateways)
            attack = rng.choice(cfg.attacks) if (cfg.attack_prob > 0 and rng.random() < cfg.attack_prob) else None
            others = [g for g in cfg.gateways if g != gw]
            multi = (rng.choice(others) if (others and rng.random() < cfg.multi_gateway_prob) else None)
            victim = rng.choice(idle) if (attack == "impersonation" and idle) else None
            events.append({"client": c, "delay": delay, "gateway": gw, "attack": attack,
                           "multi_to": multi, "victim": victim, "slow": c in slow})
        ticks.append(events)
        recent.append(set(chosen))
    return {"ticks": ticks, "restart_ticks": tuple(cfg.restart_ticks), "slow": sorted(slow)}


def _clone(params: dict) -> dict:
    return {k: (v.detach().clone() if hasattr(v, "detach") else np.array(v, copy=True)) for k, v in params.items()}


def _scale(params: dict, a: float) -> dict:
    return {k: v * a for k, v in params.items()}


def _mean(items: list) -> dict:
    out = None
    for p in items:
        if out is None:
            out = _clone(p)
        else:
            for k in out:
                out[k] = out[k] + p[k]
    return {k: v / len(items) for k, v in out.items()}


def _largest(params: dict) -> str:
    return max(params, key=lambda n: params[n].reshape(-1).shape[0])


def _nudge(params: dict, i: int) -> dict:
    """Deterministic tiny change so that two foreign updates never share a digest."""
    p = _clone(params)
    flat = p[_largest(p)].reshape(-1)
    flat[i % flat.shape[0]] += 1e-3
    return p


class Simulator:
    def __init__(self, cfg: SimConfig, scheme_name: str, policy_name: str, store_kind: str,
                 train_fn, eval_fn, init_params: dict, jobB_params: dict | None = None,
                 trace: dict | None = None, workdir: str | None = None):
        if policy_name not in POLICIES:
            raise ValueError(policy_name)
        self.cfg, self.scheme_name = cfg, scheme_name
        self.policy = POLICIES[policy_name]
        self.store_kind = store_kind
        self.train_fn, self.eval_fn = train_fn, eval_fn
        self.init_params = init_params
        self.jobB_params = jobB_params if jobB_params is not None else _scale(init_params, -1.0)
        self.trace = trace if trace is not None else make_trace(cfg)
        self.workdir = workdir or tempfile.mkdtemp(prefix="bflmec_adm_")

    # ------------------------------------------------------------------
    def _build(self):
        cfg, pol = self.cfg, self.policy
        self.scheme = load_scheme(self.scheme_name)
        reg = KeyRegistry(self.scheme_name)
        self.sks = {f"client{i}": (reg.enroll(f"client{i}") if pol.sign else None)
                    for i in range(cfg.n_clients)}
        self.history: dict[int, bytes] = {}
        self.ledger = MiniLedger(cfg.ledger_difficulty)
        if self.store_kind == "local":
            stores = {g: MemoryStore("local") for g in cfg.gateways}
        else:
            if self.store_kind == "shared_mem":
                shared = MemoryStore("shared_mem")
            elif self.store_kind == "sqlite":
                path = os.path.join(self.workdir, f"admission_{os.getpid()}_{id(self)}.db")
                if os.path.exists(path):
                    os.remove(path)
                shared = SQLiteStore(path)
            elif self.store_kind == "ledger":
                shared = LedgerStore(self.ledger)
            else:
                raise ValueError(self.store_kind)
            stores = {g: shared for g in cfg.gateways}
        self.stores = stores
        self.unique_stores = list({id(s): s for s in stores.values()}.values())
        self.gateways = {g: Gateway(g, self.scheme, reg.public_keys, pol, stores[g], cfg.job_id,
                                    cfg.tau, self.history) for g in cfg.gateways}

    def _sign(self, sk_owner, claimed, version, base, params, job=None):
        return sign_envelope(self.scheme, self.sks[sk_owner], self.policy, job or self.cfg.job_id,
                             claimed, version, base, params)

    # ------------------------------------------------------------------
    def run(self):
        cfg = self.cfg
        self._build()
        t_start = perf_counter()
        glob = _clone(self.init_params)
        version = 0
        self.history[0] = state_digest(glob)
        snapshots = {0: _clone(glob)}
        jobB_base = state_digest(self.jobB_params)
        inflight = collections.defaultdict(list)       # arrival tick -> [(env, params, gw, kind, info)]
        sent_log = collections.deque()                  # (tick, gw, env, params) honest deliveries
        replay_buf = collections.deque(maxlen=60)      # (env, params) honest envelopes seen on the wire
        sub_rows, agg_rows = [], []
        included_digest_count = collections.Counter()
        lost_on_restart = 0
        n_events = 0

        for t in range(1, cfg.ticks + 1):
            # 1) restarts + client retries --------------------------------------------------
            if t in self.trace["restart_ticks"]:
                g0 = cfg.gateways[0]
                lost_on_restart += self.stores[g0].restart()
                for (tt, gw, env, params) in list(sent_log):
                    if gw == g0 and t - cfg.retry_window <= tt < t:
                        inflight[t].append((env, params, g0, "retry", {"delay": 0, "sender": env.client_id}))

            # 2) deliveries -----------------------------------------------------------------
            for env, params, gw, kind, info in inflight.pop(t, []):
                row = {"tick": t, "gateway": gw, "kind": kind, "client": env.client_id,
                       "sender": info.get("sender", env.client_id), "update_id": env.update_id,
                       "digest": env.digest.hex(), "version": env.version,
                       "version_lag": version - env.version, "delay": info.get("delay", 0),
                       "malicious": kind in MALICIOUS_KINDS, "included_version": None, "finality_ms": None}
                ref = len(sub_rows)
                ok, reason, v_ms, s_ms = self.gateways[gw].receive(env, params, t, version, row_ref=ref)
                row.update(accepted=ok, reason=reason, verify_ms=v_ms, store_ms=s_ms, admit_ms=v_ms + s_ms)
                sub_rows.append(row)
                if kind in HONEST_KINDS:
                    sent_log.append((t, gw, env, params))
                    replay_buf.append((env, params))
            while sent_log and sent_log[0][0] < t - cfg.retry_window:
                sent_log.popleft()

            # 3) close the tick (ledger mines admissions) -----------------------------------
            for s in self.unique_stores:
                res = s.end_tick(t)
                for ref, ms in res.get("finality", []):
                    if ref is not None:
                        sub_rows[ref]["finality_ms"] = ms

            # 4) buffered aggregation ---------------------------------------------------------
            ready = sum(s.count_ready() for s in self.unique_stores)
            if ready >= cfg.buffer_k:
                new_version = version + 1
                claimed = [it for s in self.unique_stores for it in s.claim_ready(new_version)]
                glob = _mean([p for _, p in claimed])
                version = new_version
                self.history[version] = state_digest(glob)
                snapshots[version] = _clone(glob)
                for old in [v for v in snapshots if v < version - max(cfg.fork_rollback, cfg.tau) - 1]:
                    del snapshots[old]
                dup_now = 0
                for rec, _ in claimed:
                    included_digest_count[rec["digest"]] += 1
                    if included_digest_count[rec["digest"]] > 1:
                        dup_now += 1
                    if rec.get("row_ref") is not None:
                        sub_rows[rec["row_ref"]]["included_version"] = version
                txs = [{"update_id": r["update_id"], "client": r["client"], "version": r["version"],
                        "digest": r["digest"], "gateway": r["gateway"]} for r, _ in claimed]
                txs.append({"global_version": version, "global_hash": self.history[version].hex()})
                _, pow_s, nbytes = self.ledger.mine(txs, "aggregation")
                acc = self.eval_fn(glob) if self.eval_fn else None
                agg_rows.append({"tick": t, "version": version, "n_included": len(claimed),
                                 "n_unique_included": len({r['digest'] for r, _ in claimed}),
                                 "dup_inclusions_now": dup_now, "acc": acc,
                                 "wall_s": perf_counter() - t_start, "block_bytes": nbytes, "pow_s": pow_s,
                                 "state_size": sum(s.state_size() for s in self.unique_stores)})
            for s in self.unique_stores:
                s.prune(version - cfg.tau)

            # 5) training + sending -------------------------------------------------------------
            base = self.history[version]
            for ev in self.trace["ticks"][t - 1]:
                n_events += 1
                c, att, gw = ev["client"], ev["attack"], ev["gateway"]
                arrive = t + 1 + ev["delay"]
                info = {"delay": ev["delay"], "sender": c}
                honest_kind = "honest_late" if ev["delay"] > 0 else "honest"
                if att == "fork":
                    # the client is served a rolled-back snapshot labelled as the current version
                    fv = version - cfg.fork_rollback
                    fork_params = (snapshots[fv] if (fv >= 0 and fv in snapshots)
                                   else _scale(snapshots[version], 0.5))   # early run: a corrupted copy
                    local = self.train_fn(fork_params, c)
                    env = self._sign(c, c, version, state_digest(fork_params), local)
                    inflight[arrive].append((env, local, gw, "fork", info))
                    continue
                local = self.train_fn(glob, c)
                env = self._sign(c, c, version, base, local)
                if att == "tamper":
                    bad = _clone(local)
                    flat = bad[_largest(bad)].reshape(-1)
                    flat[flat.shape[0] // 2] += 10.0
                    inflight[arrive].append((env, bad, gw, "tamper", info))
                    continue
                inflight[arrive].append((env, local, gw, honest_kind, info))
                if ev["multi_to"]:
                    inflight[arrive].append((env, local, ev["multi_to"], "multi_copy", info))
                if att == "impersonation" and ev["victim"]:
                    poisoned = _scale(local, -3.0)
                    fake = self._sign(c, ev["victim"], version, base, poisoned)
                    inflight[arrive].append((fake, poisoned, gw, "impersonation", {"delay": ev["delay"], "sender": c}))
                elif att == "replay_dup":
                    inflight[arrive + 1].append((env, local, gw, "replay_dup", {"delay": ev["delay"] + 1, "sender": "attacker"}))
                elif att in ("replay_old", "relabel") and replay_buf:
                    # oldest envelope older than the window, or the oldest seen so far (early in a run)
                    old = [e for e in replay_buf if e[0].version <= version - cfg.tau - 1] or list(replay_buf)[:1]
                    o_env, o_params = old[0]
                    kind = att
                    if att == "relabel":
                        if o_env.version == version:
                            kind = "replay_dup"          # nothing to relabel yet: a plain duplicate
                        o_env = o_env.replace(version=version, base_hash=base)
                    elif o_env.version > version - cfg.tau - 1:
                        kind = "replay_in_window"         # no envelope older than the window exists yet
                    inflight[arrive].append((o_env, o_params, gw, kind, {"delay": ev["delay"], "sender": "attacker"}))
                elif att == "cross_job":
                    foreign = _nudge(self.jobB_params, n_events)
                    envB = self._sign(c, c, version, jobB_base, foreign, job="jobB")
                    envB = envB.replace(job_id=cfg.job_id)   # attacker relabels the job field
                    inflight[arrive].append((envB, foreign, gw, "cross_job", {"delay": ev["delay"], "sender": "attacker"}))

        undelivered = sum(len(v) for v in inflight.values())
        for s in self.unique_stores:
            if isinstance(s, SQLiteStore):
                s.close()
        meta = {"method": f"{self.policy.name}/{self.store_kind}", "policy": self.policy.name,
                "store": self.store_kind, "scheme": self.scheme_name, "lost_on_restart": lost_on_restart,
                "undelivered": undelivered, "final_version": version,
                "ledger_valid": self.ledger.verify(), "ledger_blocks": len(self.ledger.chain),
                **{f"cfg_{k}": (str(v) if isinstance(v, tuple) else v) for k, v in asdict(cfg).items()}}
        return sub_rows, agg_rows, meta


# ---------------------------------------------------------------------------
def run_summary(sub_rows: list, agg_rows: list, meta: dict) -> dict:
    """Per-run metrics used by the notebook and the tests."""
    import pandas as pd
    s = pd.DataFrame(sub_rows)
    a = pd.DataFrame(agg_rows)
    out = {"method": meta["method"]}
    acc_rows = s[s.accepted]
    out["duplicate_admissions"] = int(len(acc_rows) - acc_rows.digest.nunique()) if len(acc_rows) else 0
    out["duplicate_inclusions"] = int(a.dup_inclusions_now.sum()) if len(a) else 0
    for kind in ("honest", "honest_late", "multi_copy", "retry") + MALICIOUS_KINDS:
        sub = s[s.kind == kind]
        out[f"accept_{kind}"] = float(sub.accepted.mean()) if len(sub) else float("nan")
        out[f"n_{kind}"] = int(len(sub))
    # honest first submissions rejected only because the same client already has an admitted
    # update for that version (one-update-per-version policy), not because of a duplicate payload
    accepted_digests = set(acc_rows.digest)
    first = s[s.kind.isin(["honest", "honest_late"]) & ~s.accepted & (s.reason == "duplicate")]
    out["honest_policy_rejections"] = int((~first.digest.isin(accepted_digests)).sum())
    hl = s[s.kind == "honest_late"]
    out["late_included_rate"] = float(hl.included_version.notna().mean()) if len(hl) else float("nan")
    hon = s[s.kind.isin(["honest", "honest_late"])]
    out["honest_included_rate"] = float(hon.included_version.notna().mean()) if len(hon) else float("nan")
    out["malicious_included"] = int(s[s.malicious & s.included_version.notna()].shape[0])
    okh = s[s.accepted & s.kind.isin(HONEST_KINDS)]
    out["admit_ms_p50"] = float(okh.admit_ms.quantile(0.5)) if len(okh) else float("nan")
    out["admit_ms_p95"] = float(okh.admit_ms.quantile(0.95)) if len(okh) else float("nan")
    fin = okh.finality_ms.dropna() if "finality_ms" in okh else []
    out["finality_ms_p95"] = float(fin.quantile(0.95)) if len(fin) else float("nan")
    out["final_acc"] = float(a.acc.iloc[-1]) if len(a) and a.acc.notna().any() else float("nan")
    out["n_fedavg"] = int(len(a))
    out["wall_s"] = float(a.wall_s.iloc[-1]) if len(a) else float("nan")
    out["max_state_size"] = int(a.state_size.max()) if len(a) else 0
    out["mean_block_kB"] = float(a.block_bytes.mean() / 1024) if len(a) else float("nan")
    out["lost_on_restart"] = meta["lost_on_restart"]
    out["ledger_valid"] = meta["ledger_valid"]
    return out
