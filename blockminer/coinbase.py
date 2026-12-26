"""Coinbase transaction: subsidy, BIP34 height, BIP141 witness commitment."""

from typing import List, Optional

from keyforge.hashes import hash256

from .merkle import merkle_root
from .script import OP_RETURN, push_data, push_int
from .tx import COIN, Tx, TxIn, TxOut

HALVING_INTERVAL = 210_000
WITNESS_COMMITMENT_HEADER = bytes.fromhex("aa21a9ed")
WITNESS_RESERVED_VALUE = b"\x00" * 32


def block_subsidy(height: int) -> int:
    """New coins per block: 50 BTC halved every 210,000 blocks, 0 after 64 halvings."""
    halvings = height // HALVING_INTERVAL
    if halvings >= 64:
        return 0
    return (50 * COIN) >> halvings


def witness_merkle_root(wtxids: List[bytes]) -> bytes:
    """Merkle root of wtxids where the coinbase slot (first) is 32 zero bytes."""
    return merkle_root([b"\x00" * 32] + list(wtxids[1:]))


def witness_commitment(wtxids: List[bytes], reserved: bytes = WITNESS_RESERVED_VALUE) -> bytes:
    """hash256(witness root || witness reserved value)."""
    return hash256(witness_merkle_root(wtxids) + reserved)


def commitment_script(commitment: bytes) -> bytes:
    """OP_RETURN OP_PUSHBYTES_36 aa21a9ed <32-byte commitment>."""
    return bytes([OP_RETURN, 0x24]) + WITNESS_COMMITMENT_HEADER + commitment


def find_commitment(coinbase: Tx) -> Optional[bytes]:
    """Return the commitment from the LAST matching output, as BIP141 says."""
    found = None
    for out in coinbase.outputs:
        spk = out.script_pubkey
        if len(spk) >= 38 and spk[:2] == bytes([OP_RETURN, 0x24]) and spk[2:6] == WITNESS_COMMITMENT_HEADER:
            found = spk[6:38]
    return found


def build_coinbase(height: int, fees: int, payout_script: bytes, wtxids: List[bytes],
                   extra_nonce: int = 0, tag: bytes = b"/blockminer/",
                   with_commitment: Optional[bool] = None) -> Tx:
    """Build the coinbase. wtxids are the block's other transactions (no coinbase).

    The witness commitment is added unless with_commitment is False (Core
    always adds it once segwit is active). With a commitment, the coinbase
    witness is the 32-byte reserved value.
    """
    script_sig = push_int(height) + push_data(extra_nonce.to_bytes(8, "little")) + push_data(tag)
    if not 2 <= len(script_sig) <= 100:
        raise ValueError("coinbase scriptSig must be 2..100 bytes")
    outputs = [TxOut(block_subsidy(height) + fees, payout_script)]
    add = True if with_commitment is None else with_commitment
    txin = TxIn(b"\x00" * 32, 0xFFFFFFFF, script_sig, 0xFFFFFFFF)
    if add:
        commit = witness_commitment([b"\x00" * 32] + list(wtxids))
        outputs.append(TxOut(0, commitment_script(commit)))
        txin.witness = [WITNESS_RESERVED_VALUE]
    return Tx(2, [txin], outputs, 0)
