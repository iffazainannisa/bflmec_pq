"""Context-bound post-quantum update authentication for asynchronous BFL-MEC.

Each client signs the SHA3-256 digest of its full model update (not ``str()``,
which truncates large tensors) with its own ML-DSA / SLH-DSA key. The signature
is bound, via the FIPS 204/205 context string, to:

    client ID  ||  global round r  ||  hash of the global model the update was trained on

Edge nodes (miners) accept an update only if
    1. the client is registered (public key in the genesis block),
    2. current_round - tau <= r <= current_round   (bounded staleness, async-friendly),
    3. the base global-model hash matches the chain's history for round r,
    4. (client, r) has not been accepted before          (replay cache, pruned outside the window),
    5. the recomputed digest of the received parameters matches,
    6. the PQ signature verifies under the client's key and the reconstructed context.

Two baselines are provided for comparison:
    * LegacyAuth  - the original FAIR-BFL+ notebook: one shared key pair for all
                    clients, signature over str(params), no context.
    * HashOnlyAuth - per-client keys + signature over the update digest, no context
                    (the design used by PQS-BFL, Li et al. and Castiglione et al.).
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from importlib import import_module

import numpy as np
import pqcrypto

SCHEMES = {
    "ML-DSA-44": "ml_dsa_44",
    "ML-DSA-65": "ml_dsa_65",
    "ML-DSA-87": "ml_dsa_87",
    "SLH-DSA-SHA2-128f": "slh_dsa_sha2_128f",
}

CTX_TAG = b"BFLMEC/upd/v1"  # domain separation for the context string
MAX_CTX_LEN = 255           # FIPS 204/205 limit on the context string


def load_scheme(name: str):
    """Return the pqcrypto module (keygen/sign/verify) for a scheme name."""
    if name not in SCHEMES:
        raise ValueError(f"Unknown scheme {name!r}; choose from {list(SCHEMES)}")
    return import_module("pqcrypto.sign." + SCHEMES[name])


# ---------------------------------------------------------------------------
# Canonical digest of a model update
# ---------------------------------------------------------------------------
def _to_numpy(t) -> np.ndarray:
    if hasattr(t, "detach"):          # torch.Tensor
        t = t.detach().cpu()
    if hasattr(t, "numpy"):
        return t.numpy()
    return np.asarray(t)


def state_digest(params: dict) -> bytes:
    """SHA3-256 over every byte of every tensor, in sorted key order.

    Name, dtype and shape are length-prefixed so two different state dicts can
    never serialise to the same byte stream.
    """
    h = hashlib.sha3_256()
    h.update(b"BFLMEC/state/v1")
    for key in sorted(params):
        a = np.ascontiguousarray(_to_numpy(params[key]))
        if a.dtype.byteorder == ">":
            a = a.astype(a.dtype.newbyteorder("<"))
        kb = key.encode()
        db = a.dtype.str.encode()
        h.update(struct.pack("<I", len(kb)) + kb)
        h.update(struct.pack("<I", len(db)) + db)
        h.update(struct.pack("<I", a.ndim) + struct.pack(f"<{a.ndim}q", *a.shape))
        h.update(struct.pack("<Q", a.nbytes))
        h.update(memoryview(a).cast("B"))
    return h.digest()


def make_context(client_id: str, rnd: int, base_hash: bytes) -> bytes:
    """FIPS 204/205 context string binding the signature to who / when / on-what."""
    cid = client_id.encode()
    if len(cid) > 64:
        raise ValueError("client_id longer than 64 bytes")
    if len(base_hash) != 32:
        raise ValueError("base_hash must be 32 bytes (SHA3-256)")
    ctx = CTX_TAG + bytes([len(cid)]) + cid + struct.pack("<Q", rnd) + base_hash
    assert len(ctx) <= MAX_CTX_LEN
    return ctx


# ---------------------------------------------------------------------------
# Signed update record (what goes into a block)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SignedUpdate:
    client_id: str
    round: int
    base_hash: bytes   # hash of the global model the client trained on
    digest: bytes      # state_digest(local params)
    signature: bytes

    def record_bytes(self) -> bytes:
        """Compact binary encoding stored in a block (length-prefixed fields)."""
        cid = self.client_id.encode()
        return (bytes([len(cid)]) + cid + struct.pack("<Q", self.round)
                + self.base_hash + self.digest
                + struct.pack("<I", len(self.signature)) + self.signature)

    def to_json(self) -> dict:
        return {"sender": self.client_id, "round": self.round,
                "base_hash": self.base_hash.hex(), "digest": self.digest.hex(),
                "signature": self.signature.hex()}


# ---------------------------------------------------------------------------
# Proposed scheme: context-bound, per-client keys
# ---------------------------------------------------------------------------
class KeyRegistry:
    """Public keys of enrolled clients; serialised into the genesis block."""

    def __init__(self, scheme_name: str):
        self.scheme_name = scheme_name
        self.scheme = load_scheme(scheme_name)
        self.public_keys: dict[str, bytes] = {}

    def enroll(self, client_id: str) -> bytes:
        """Generate a key pair for a client; return the secret key to the client."""
        if client_id in self.public_keys:
            raise ValueError(f"{client_id} already enrolled")
        pk, sk = self.scheme.keygen()
        self.public_keys[client_id] = pk
        return sk

    def genesis_transactions(self) -> list[dict]:
        return [{"register": cid, "scheme": self.scheme_name, "pk": pk.hex()}
                for cid, pk in self.public_keys.items()]


def sign_update(scheme, sk: bytes, client_id: str, rnd: int, base_hash: bytes,
                params: dict, digest: bytes | None = None) -> SignedUpdate:
    digest = state_digest(params) if digest is None else digest
    sig = scheme.sign(sk, digest, context=make_context(client_id, rnd, base_hash))
    return SignedUpdate(client_id, rnd, base_hash, digest, sig)


class UpdateVerifier:
    """Edge-node admission check for the proposed scheme."""

    def __init__(self, registry: KeyRegistry, tau: int):
        if tau < 0:
            raise ValueError("tau must be >= 0")
        self.scheme = registry.scheme
        self.public_keys = registry.public_keys
        self.tau = tau
        self.global_history: dict[int, bytes] = {}   # round -> global-model hash
        self.accepted: set[tuple[str, int]] = set()  # replay cache

    def set_global(self, rnd: int, global_hash: bytes) -> None:
        self.global_history[rnd] = global_hash
        # Entries older than the window are rejected by the round check anyway,
        # so the cache stays bounded by (#clients x (tau+1)).
        self.accepted = {k for k in self.accepted if k[1] >= rnd - self.tau}

    def verify(self, upd: SignedUpdate, params: dict, current_round: int,
               digest: bytes | None = None) -> tuple[bool, str]:
        pk = self.public_keys.get(upd.client_id)
        if pk is None:
            return False, "unregistered_client"
        if upd.round > current_round:
            return False, "future_round"
        if upd.round < current_round - self.tau:
            return False, "stale_beyond_tau"
        if self.global_history.get(upd.round) != upd.base_hash:
            return False, "unknown_base_model"
        if (upd.client_id, upd.round) in self.accepted:
            return False, "replay"
        digest = state_digest(params) if digest is None else digest
        if digest != upd.digest:
            return False, "digest_mismatch"
        try:
            self.scheme.verify(pk, upd.digest, upd.signature,
                               context=make_context(upd.client_id, upd.round, upd.base_hash))
        except pqcrypto.InvalidSignatureError:
            return False, "bad_signature"
        self.accepted.add((upd.client_id, upd.round))
        return True, "ok"


# ---------------------------------------------------------------------------
# Baselines
# ---------------------------------------------------------------------------
class LegacyAuth:
    """Original FAIR-BFL+ notebook: one key pair shared by every client, message = str(params)."""

    def __init__(self, scheme_name: str):
        self.scheme = load_scheme(scheme_name)
        self.pk, self.sk = self.scheme.keygen()

    @staticmethod
    def message(params: dict) -> bytes:
        return bytes(str(params), encoding="utf8")

    def sign(self, params: dict) -> bytes:
        return self.scheme.sign(self.sk, self.message(params))

    def verify(self, params: dict, signature: bytes) -> tuple[bool, str]:
        try:
            self.scheme.verify(self.pk, self.message(params), signature)
            return True, "ok"
        except pqcrypto.InvalidSignatureError:
            return False, "bad_signature"


class HashOnlyAuth:
    """Per-client keys, signature over the full-update digest, no context binding."""

    def __init__(self, registry: KeyRegistry):
        self.scheme = registry.scheme
        self.public_keys = registry.public_keys

    def sign(self, sk: bytes, params: dict) -> tuple[bytes, bytes]:
        d = state_digest(params)
        return d, self.scheme.sign(sk, d)

    def verify(self, client_id: str, params: dict, digest: bytes,
               signature: bytes) -> tuple[bool, str]:
        pk = self.public_keys.get(client_id)
        if pk is None:
            return False, "unregistered_client"
        if state_digest(params) != digest:
            return False, "digest_mismatch"
        try:
            self.scheme.verify(pk, digest, signature)
            return True, "ok"
        except pqcrypto.InvalidSignatureError:
            return False, "bad_signature"
