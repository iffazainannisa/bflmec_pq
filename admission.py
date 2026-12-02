"""Post-quantum update admission for buffered asynchronous FL across edge gateways (v4).

An update *envelope* carries (job, client, model version, base-model hash, update digest, signature).

* A **policy** decides what the signature binds and whether duplicates are tracked:
    none         no signature, no checks (overhead / attack-impact baseline)
    digest_only  per-client ML-DSA signature over the update digest only (PQS-BFL-style signing)
    meta_dup     + job, client and model version bound through the FIPS 204/205 context,
                   staleness window tau, at most one admitted update per (job, client, version)
    meta_base    + base-model hash bound and checked against the version history
* An **admission store** decides where duplicate/inclusion state lives:
    local        per-gateway memory (the v1-v3 verifier); lost on restart
    shared_mem   one in-memory service shared by all gateways; lost on restart
    sqlite       one durable SQLite database shared by all gateways; atomic UNIQUE insert,
                 idempotent claim for aggregation; survives restart
    ledger       shared append-only chain; an admission is final once mined (PoW); the mempool
                 is lost on restart, mined blocks survive

Update payloads (model weights) are kept in process memory by every store. For the durable
stores this models a durable payload store (disk/IPFS); it is an assumption of the simulation.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import sqlite3
import struct
import threading
import uuid
from dataclasses import dataclass
from time import perf_counter

import pqcrypto

from pq_auth import state_digest

CTX_TAG = b"BFLMEC/adm/v2"


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Policy:
    name: str
    sign: bool        # client signs the update at all
    bind_meta: bool   # signature binds job, client, version (via FIPS 204/205 context)
    bind_base: bool   # signature binds the base-model hash; gateway checks it against history
    dedup: bool       # at most one admitted update per (job, client, version)


POLICIES = {p.name: p for p in [
    Policy("none", False, False, False, False),
    Policy("digest_only", True, False, False, False),
    Policy("meta_dup", True, True, False, True),
    Policy("meta_base", True, True, True, True),
]}

STORE_KINDS = ("local", "shared_mem", "sqlite", "ledger")


def make_context(job_id: str, client_id: str, version: int, base_hash: bytes | None = None) -> bytes:
    """FIPS 204/205 context: job || client || model version [|| base-model hash]."""
    j, c = job_id.encode(), client_id.encode()
    if len(j) > 32:
        raise ValueError("job_id longer than 32 bytes")
    if len(c) > 64:
        raise ValueError("client_id longer than 64 bytes")
    if version < 0:
        raise ValueError("version must be >= 0")
    ctx = CTX_TAG + bytes([len(j)]) + j + bytes([len(c)]) + c + struct.pack("<Q", version)
    if base_hash is not None:
        if len(base_hash) != 32:
            raise ValueError("base_hash must be 32 bytes")
        ctx += base_hash
    assert len(ctx) <= 255
    return ctx


# ---------------------------------------------------------------------------
# Envelope
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Envelope:
    job_id: str
    client_id: str
    version: int
    base_hash: bytes
    digest: bytes
    signature: bytes

    @property
    def update_id(self) -> str:
        """Identifier of the declared update (all metadata + digest)."""
        h = hashlib.sha3_256(b"BFLMEC/uid/v2")
        for s in (self.job_id.encode(), self.client_id.encode()):
            h.update(struct.pack("<I", len(s)) + s)
        h.update(struct.pack("<Q", self.version) + self.base_hash + self.digest)
        return h.hexdigest()

    @property
    def dedup_key(self) -> str:
        return f"{self.job_id}|{self.client_id}|{self.version}"

    def replace(self, **kw) -> "Envelope":
        return dataclasses.replace(self, **kw)

    def record(self) -> dict:
        return {"update_id": self.update_id, "job": self.job_id, "client": self.client_id,
                "version": self.version, "base_hash": self.base_hash.hex(),
                "digest": self.digest.hex(), "signature": self.signature.hex()}


def sign_envelope(scheme, sk: bytes | None, policy: Policy, job_id: str, client_id: str,
                  version: int, base_hash: bytes, params: dict, digest: bytes | None = None) -> Envelope:
    digest = state_digest(params) if digest is None else digest
    if not policy.sign:
        sig = b""
    elif policy.bind_meta:
        ctx = make_context(job_id, client_id, version, base_hash if policy.bind_base else None)
        sig = scheme.sign(sk, digest, context=ctx)
    else:
        sig = scheme.sign(sk, digest)
    return Envelope(job_id, client_id, version, base_hash, digest, sig)


# ---------------------------------------------------------------------------
# Admission stores
# ---------------------------------------------------------------------------
class AdmissionStore:
    kind = "abstract"
    shared = False
    durable = False

    def try_admit(self, env: Envelope, params, gateway: str, tick: int, dedup: bool,
                  row_ref=None) -> tuple[bool, str]:
        raise NotImplementedError

    def count_ready(self) -> int:
        raise NotImplementedError

    def claim_ready(self, version: int) -> list[tuple[dict, object]]:
        """Atomically take every ready update and mark it as included in `version`."""
        raise NotImplementedError

    def restart(self) -> int:
        """Simulate a restart of the admission service; return #pending payloads lost."""
        raise NotImplementedError

    def end_tick(self, tick: int) -> dict:
        return {}

    def state_size(self) -> int:
        """Number of duplicate-tracking entries held (memory/storage cost of the window)."""
        return 0

    def prune(self, min_version: int) -> None:
        """Drop duplicate-tracking entries older than the staleness window (they are rejected anyway)."""


class MemoryStore(AdmissionStore):
    """In-memory store: one per gateway ('local') or one shared by all gateways ('shared_mem')."""

    def __init__(self, kind: str = "local"):
        if kind not in ("local", "shared_mem"):
            raise ValueError(kind)
        self.kind = kind
        self.shared = kind == "shared_mem"
        self._lock = threading.Lock()
        self._reset()

    def _reset(self):
        self.keys: dict[str, int] = {}               # dedup_key -> version
        self.pending: list[tuple[dict, object]] = []

    def try_admit(self, env, params, gateway, tick, dedup, row_ref=None):
        with self._lock:                              # check-and-insert is atomic
            if dedup:
                if env.dedup_key in self.keys:
                    return False, "duplicate"
                self.keys[env.dedup_key] = env.version
            self.pending.append(({**env.record(), "gateway": gateway, "tick": tick, "row_ref": row_ref}, params))
        return True, "ok"

    def count_ready(self):
        return len(self.pending)

    def claim_ready(self, version):
        with self._lock:
            items, self.pending = self.pending, []
        return items

    def restart(self):
        with self._lock:
            lost = len(self.pending)
            self._reset()
        return lost

    def state_size(self):
        return len(self.keys)

    def prune(self, min_version):
        with self._lock:
            self.keys = {k: v for k, v in self.keys.items() if v >= min_version}


class SQLiteStore(AdmissionStore):
    """Shared durable store. Every gateway may open its own connection to the same file."""

    kind = "sqlite"
    shared = True
    durable = True
    SCHEMA = """CREATE TABLE IF NOT EXISTS admissions(
        row INTEGER PRIMARY KEY AUTOINCREMENT,
        dedup_key TEXT NOT NULL UNIQUE,
        update_id TEXT NOT NULL,
        version INTEGER NOT NULL,
        record TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'admitted',
        included_version INTEGER)"""

    def __init__(self, path: str, payloads: dict | None = None):
        self.path = path
        self.payloads = {} if payloads is None else payloads   # row -> params (assumed durable)
        self._connect()

    def _connect(self):
        self.conn = sqlite3.connect(self.path, isolation_level=None, timeout=30, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.execute(self.SCHEMA)

    def try_admit(self, env, params, gateway, tick, dedup, row_ref=None):
        key = env.dedup_key if dedup else f"nodedup:{uuid.uuid4().hex}"
        rec = {**env.record(), "gateway": gateway, "tick": tick, "row_ref": row_ref}
        try:
            cur = self.conn.execute(
                "INSERT INTO admissions(dedup_key, update_id, version, record) VALUES (?,?,?,?)",
                (key, env.update_id, env.version, json.dumps(rec)))
        except sqlite3.IntegrityError:
            return False, "duplicate"
        self.payloads[cur.lastrowid] = params
        return True, "ok"

    def count_ready(self):
        return self.conn.execute("SELECT COUNT(*) FROM admissions WHERE status='admitted'").fetchone()[0]

    def claim_ready(self, version):
        # BEGIN IMMEDIATE takes the write lock first, so two aggregators can never claim the same row.
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            rows = self.conn.execute(
                "SELECT row, record FROM admissions WHERE status='admitted' ORDER BY row").fetchall()
            if rows:
                ids = [r[0] for r in rows]
                q = ",".join("?" * len(ids))
                self.conn.execute(
                    f"UPDATE admissions SET status='included', included_version=? WHERE row IN ({q})",
                    [version, *ids])
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise
        return [(json.loads(rec), self.payloads.pop(row)) for row, rec in rows]

    def restart(self):
        self.conn.close()
        self._connect()
        return 0

    def state_size(self):
        return self.conn.execute("SELECT COUNT(*) FROM admissions").fetchone()[0]

    def included_counts(self) -> dict[str, int]:
        return dict(self.conn.execute(
            "SELECT update_id, COUNT(*) FROM admissions WHERE status='included' GROUP BY update_id").fetchall())

    def close(self):
        self.conn.close()


class MiniLedger:
    """Append-only hash chain with proof of work over a SHA-256 root of the transactions."""

    def __init__(self, difficulty: int = 4):
        self.difficulty = difficulty
        self.chain = [{"index": 0, "kind": "genesis", "txs": [], "root": "", "prev": "", "nonce": 0}]

    @staticmethod
    def block_hash(block: dict) -> str:
        return hashlib.sha256(json.dumps(block, sort_keys=True).encode()).hexdigest()

    def mine(self, txs: list, kind: str) -> tuple[dict, float, int]:
        t = perf_counter()
        root = hashlib.sha256(json.dumps(txs, sort_keys=True).encode()).hexdigest()
        prev = self.block_hash(self.chain[-1])
        prefix, nonce = "0" * self.difficulty, 0
        while not hashlib.sha256(f"{root}{prev}{nonce}".encode()).hexdigest().startswith(prefix):
            nonce += 1
        block = {"index": len(self.chain), "kind": kind, "txs": txs, "root": root, "prev": prev, "nonce": nonce}
        self.chain.append(block)
        return block, perf_counter() - t, len(json.dumps(block).encode())

    def verify(self) -> bool:
        prefix = "0" * self.difficulty
        for i in range(1, len(self.chain)):
            b, p = self.chain[i], self.chain[i - 1]
            root = hashlib.sha256(json.dumps(b["txs"], sort_keys=True).encode()).hexdigest()
            if b["prev"] != self.block_hash(p) or b["root"] != root:
                return False
            if not hashlib.sha256(f"{root}{b['prev']}{b['nonce']}".encode()).hexdigest().startswith(prefix):
                return False
        return True


class LedgerStore(AdmissionStore):
    """Shared ledger: admissions enter a mempool and become final when mined at the end of a tick."""

    kind = "ledger"
    shared = True
    durable = True

    def __init__(self, ledger: MiniLedger):
        self.ledger = ledger
        self.committed: dict[str, int] = {}   # dedup_key -> version (derived from mined blocks)
        self.ready: list[tuple[dict, object]] = []
        self._lock = threading.Lock()
        self._reset_mempool()

    def _reset_mempool(self):
        self.mempool: list[tuple[dict, object, float]] = []
        self.mempool_keys: set[str] = set()

    def try_admit(self, env, params, gateway, tick, dedup, row_ref=None):
        with self._lock:
            if dedup:
                if env.dedup_key in self.committed or env.dedup_key in self.mempool_keys:
                    return False, "duplicate"
                self.mempool_keys.add(env.dedup_key)
            rec = {**env.record(), "gateway": gateway, "tick": tick, "row_ref": row_ref,
                   "dedup_key": env.dedup_key if dedup else None}
            self.mempool.append((rec, params, perf_counter()))
        return True, "ok"

    def end_tick(self, tick):
        with self._lock:
            if not self.mempool:
                return {"finality": [], "pow_s": 0.0, "block_bytes": 0}
            txs = [{k: v for k, v in rec.items() if k != "row_ref"} for rec, _, _ in self.mempool]
            _, pow_s, nbytes = self.ledger.mine(txs, "admission")
            now = perf_counter()
            fin = []
            for rec, params, t_in in self.mempool:
                if rec["dedup_key"]:
                    self.committed[rec["dedup_key"]] = rec["version"]
                self.ready.append((rec, params))
                fin.append((rec["row_ref"], 1e3 * (now - t_in)))
            self._reset_mempool()
        return {"finality": fin, "pow_s": pow_s, "block_bytes": nbytes}

    def count_ready(self):
        return len(self.ready)

    def claim_ready(self, version):
        with self._lock:
            items, self.ready = self.ready, []
        return items

    def restart(self):
        with self._lock:
            lost = len(self.mempool)
            self._reset_mempool()
        return lost

    def state_size(self):
        return len(self.committed)

    def prune(self, min_version):
        with self._lock:
            self.committed = {k: v for k, v in self.committed.items() if v >= min_version}


# ---------------------------------------------------------------------------
# Gateway (edge node) verifier
# ---------------------------------------------------------------------------
class Gateway:
    def __init__(self, name: str, scheme, public_keys: dict, policy: Policy, store: AdmissionStore,
                 job_id: str, tau: int, history: dict):
        if tau < 0:
            raise ValueError("tau must be >= 0")
        self.name, self.scheme, self.public_keys = name, scheme, public_keys
        self.policy, self.store, self.job_id, self.tau = policy, store, job_id, tau
        self.history = history            # version -> base-model hash (shared view of the chain)

    def receive(self, env: Envelope, params, tick: int, current_version: int,
                row_ref=None) -> tuple[bool, str, float, float]:
        """Verify then atomically admit. Returns (accepted, reason, verify_ms, store_ms)."""
        t0 = perf_counter()
        reason = self._verify(env, params, current_version)
        t1 = perf_counter()
        if reason != "ok":
            return False, reason, 1e3 * (t1 - t0), 0.0
        ok, reason = self.store.try_admit(env, params, self.name, tick, self.policy.dedup, row_ref)
        return ok, reason, 1e3 * (t1 - t0), 1e3 * (perf_counter() - t1)

    def _verify(self, env: Envelope, params, current_version: int) -> str:
        p = self.policy
        if not p.sign:
            return "ok"
        pk = self.public_keys.get(env.client_id)
        if pk is None:
            return "unregistered_client"
        if p.bind_meta:
            if env.job_id != self.job_id:
                return "wrong_job"
            if env.version > current_version:
                return "future_version"
            if env.version < current_version - self.tau:
                return "stale_beyond_tau"
            if p.bind_base and self.history.get(env.version) != env.base_hash:
                return "unknown_base_model"
        if state_digest(params) != env.digest:
            return "digest_mismatch"
        try:
            if p.bind_meta:
                ctx = make_context(env.job_id, env.client_id, env.version,
                                   env.base_hash if p.bind_base else None)
                self.scheme.verify(pk, env.digest, env.signature, context=ctx)
            else:
                self.scheme.verify(pk, env.digest, env.signature)
        except pqcrypto.InvalidSignatureError:
            return "bad_signature"
        return "ok"
