# pragma version ^0.4.0
# Minimal on-chain anchor for PQ-signed FL updates.
# Signatures are verified off-chain by edge nodes/miners (as in BFL-MEC);
# the chain records public keys, (client, round) -> digest, and the signature.

event UpdateAnchored:
    client: indexed(bytes32)
    rnd: indexed(uint64)
    base_hash: bytes32
    digest: bytes32
    sig: Bytes[17088]

pub_keys: public(HashMap[bytes32, Bytes[2592]])
anchored: public(HashMap[bytes32, HashMap[uint64, bytes32]])
stored_sigs: HashMap[bytes32, HashMap[uint64, Bytes[17088]]]


@external
def register(client: bytes32, pk: Bytes[2592]):
    assert len(self.pub_keys[client]) == 0, "already registered"
    self.pub_keys[client] = pk


@external
def anchor_event(client: bytes32, rnd: uint64, base_hash: bytes32, digest: bytes32, sig: Bytes[17088]):
    # signature kept in the transaction log (cheap); digest kept in storage
    assert self.anchored[client][rnd] == empty(bytes32), "replay"
    self.anchored[client][rnd] = digest
    log UpdateAnchored(client=client, rnd=rnd, base_hash=base_hash, digest=digest, sig=sig)


@external
def anchor_storage(client: bytes32, rnd: uint64, base_hash: bytes32, digest: bytes32, sig: Bytes[17088]):
    # signature kept in contract storage (readable by other contracts, expensive)
    assert self.anchored[client][rnd] == empty(bytes32), "replay"
    self.anchored[client][rnd] = digest
    self.stored_sigs[client][rnd] = sig
