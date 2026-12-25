"""Signature hashes against official vectors.

- Bitcoin Core src/test/data/sighash.json (legacy SignatureHash, 500 cases)
- BIP143 examples (bip-0143.mediawiki)
- BIP341 wallet test vectors, key path spending
"""

import json
import os

import pytest
from keyforge import ecdsa, schnorr
from keyforge.secp256k1 import g_mul

from blockminer.sighash import (bip143_preimage, bip143_sighash, bip341_sighash, bip341_sigmsg,
                                legacy_sighash)
from blockminer.tx import COIN, Tx, TxOut
from blockminer.validate import verify_input

VEC = os.path.join(os.path.dirname(__file__), "..", "vectors")


def _load_sighash_json():
    with open(os.path.join(VEC, "sighash.json")) as f:
        rows = json.load(f)
    return [r for r in rows if len(r) == 5]


SIGHASH_ROWS = _load_sighash_json()


def test_sighash_json_has_500_cases():
    assert len(SIGHASH_ROWS) == 500


@pytest.mark.parametrize("row", SIGHASH_ROWS, ids=[str(i) for i in range(len(SIGHASH_ROWS))])
def test_core_sighash_json(row):
    raw, script, n_in, hash_type, expected = row
    tx = Tx.from_hex(raw)
    got = legacy_sighash(tx, n_in, bytes.fromhex(script), hash_type)
    assert got[::-1].hex() == expected


# ---------- BIP143 ----------

with open(os.path.join(VEC, "bip-0143.mediawiki")) as f:
    BIP143_TEXT = f.read()

P2WSH_6OF6 = ("56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae"
              "8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f49"
              "2580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6"
              "d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a5"
              "5ad5dfbe673a9f01d9f0c19617681024306b56ae")
TX_P2WPKH = ("0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b8"
             "04cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a914"
             "8280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f016"
             "7faa815988ac11000000")
TX_P2SH_P2WPKH = ("0100000001db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a54770100000000feffffff02b8b4"
                  "eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac0008af2f000000001976a914fd270b1e"
                  "e6abcaea97fea7ad0402e8bd8ad6d77c88ac92040000")
TX_P2WSH = ("0100000002fe3dc9208094f3ffd12645477b3dc56f60ec4fa8e6f5d67c565d1c6b9216b36e0000000000ffffffff0815cf02"
            "0f013ed6cf91d29f4202e8a58726b1ac6c79da47c23d1bee0a6925f80000000000ffffffff0100f2052a010000001976a914"
            "a30741f8145e5acadf23f751864167f32e0963f788ac00000000")
TX_P2WSH_ACP = ("0100000002e9b542c5176808107ff1df906f46bb1f2583b16112b95ee5380665ba7fcfc0010000000000ffffffff80e68831"
                "516392fcd100d186b3c2c7b95c80b53c77e77c35ba03a66b429a2a1b0000000000ffffffff0280969800000000001976a914"
                "de4b231626ef508c9a74a8517e6783c0546d6b2888ac80969800000000001976a9146648a8cd4531e1ec47f35916de8e2592"
                "37294d1e88ac00000000")
TX_6OF6 = ("010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435"
           "000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af51"
           "1e6e84c138dbbd3c3ee41588ac00000000")
TX_NO_FAD = ("010000000169c12106097dc2e0526493ef67f21269fe888ef05c7a3a5dacab38e1ac8387f14c1d000000ffffffff01010000"
             "00000000000000000000")
FAD_SCRIPT = ("ad4830450220487fb382c4974de3f7d834c1b617fe15860828c7f96454490edd6d891556dcc9022100baf95feb48f845d5bfc"
              "9882eb6aeefa1bc3790e39f59eaa46ff7f15ae626c53e01")

# (tx, input, scriptCode without length prefix, amount sats, hash type, sigHash from the BIP)
BIP143_CASES = [
    (TX_P2WPKH, 1, "76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac", 6 * COIN, 1,
     "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"),
    (TX_P2SH_P2WPKH, 0, "76a91479091972186c449eb1ded22b78e40d009bdf008988ac", 10 * COIN, 1,
     "64f3b0f4dd2bb3aa1ce8566d220cc74dda9df97d8490cc81d89d735c92e59fb6"),
    (TX_P2WSH, 1, "21026dccc749adc2a9d0d89497ac511f760f45c47dc5ed9cf352a58ac706453880aeadab210255a9626aebf5e29c0e"
     "6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac", 49 * COIN, 3,
     "82dde6e4f1e94d02c2b7ad03d2115d691f48d064e9d52f58194a6637e4194391"),
    (TX_P2WSH, 1, "210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac", 49 * COIN, 3,
     "fef7bd749cce710c5c052bd796df1af0d935e59cea63736268bcbe2d2134fc47"),
    (TX_P2WSH_ACP, 0, "0063ab68210392972e2eb617b2388771abe27235fd5ac44af8e61693261550447a4c3e39da98ac", 16777215,
     0x83, "e9071e75e25b8a1e298a72f0d2e9f4f95a0f5cdf86a533cda597eb402ed13b3a"),
    (TX_P2WSH_ACP, 1, "68210392972e2eb617b2388771abe27235fd5ac44af8e61693261550447a4c3e39da98ac", 16777215,
     0x83, "cd72f1f1a433ee9df816857fad88d8ebd97e09a75cd481583eb841c330275e54"),
    (TX_6OF6, 0, P2WSH_6OF6, 987654321, 0x01, "185c0be5263dce5b4bb50a047973c1b6272bfbd0103a89444597dc40b248ee7c"),
    (TX_6OF6, 0, P2WSH_6OF6, 987654321, 0x02, "e9733bc60ea13c95c6527066bb975a2ff29a925e80aa14c213f686cbae5d2f36"),
    (TX_6OF6, 0, P2WSH_6OF6, 987654321, 0x03, "1e1f1c303dc025bd664acb72e583e933fae4cff9148bf78c157d1e8f78530aea"),
    (TX_6OF6, 0, P2WSH_6OF6, 987654321, 0x81, "2a67f03e63a6a422125878b40b82da593be8d4efaafe88ee528af6e5a9955c6e"),
    (TX_6OF6, 0, P2WSH_6OF6, 987654321, 0x82, "781ba15f3779d5542ce8ecb5c18716733a5ee42a6f51488ec96154934e2c890a"),
    (TX_6OF6, 0, P2WSH_6OF6, 987654321, 0x83, "511e8e52ed574121fc1b654970395502128263f62662e076dc6baf05c2e6a99b"),
    (TX_NO_FAD, 0, FAD_SCRIPT, 200000, 1, "71c9cd9b2869b9c70b01b1f0360c148f42dee72297db312638df136f43311f23"),
]


@pytest.mark.parametrize("case", BIP143_CASES, ids=[c[5][:8] for c in BIP143_CASES])
def test_bip143_examples(case):
    tx_hex, n, code, amount, ht, expected = case
    assert tx_hex in BIP143_TEXT.replace("\n", "") or tx_hex[:60] in BIP143_TEXT
    assert expected in BIP143_TEXT      # the number really comes from the BIP file
    tx = Tx.from_hex(tx_hex)
    assert bip143_sighash(tx, n, bytes.fromhex(code), amount, ht).hex() == expected


def test_bip143_preimage_matches_text():
    """The 0x83 example prints its full preimage; ours must be byte-identical."""
    tx = Tx.from_hex(TX_P2WSH_ACP)
    pre = bip143_preimage(tx, 0, bytes.fromhex(BIP143_CASES[4][2]), 16777215, 0x83)
    assert pre.hex() in BIP143_TEXT


def test_bip143_signed_p2wpkh_and_legacy_p2pk_verify():
    """Signed tx from the BIP: the P2WPKH input passes our checker, the P2PK
    input's legacy signature verifies against our legacy sighash."""
    signed = Tx.from_hex(
        "01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f000000004948304502210"
        "08b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c0"
        "489bc22ede944ccf4ecbab4cc618ef3ed01eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b9"
        "0ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac909351"
        "0d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac000247304402203609e17b84f6a7d30c80bfa6"
        "10b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02d"
        "e67eebee0121025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee635711000000")
    p2pk = bytes.fromhex("2103c9f4836b9a4f77fc0d81f7bcb01b7f1b35916864b9476c241ce9fc198bd25432ac")
    spent = [TxOut(625_000_000, p2pk),
             TxOut(600_000_000, bytes.fromhex("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1"))]
    assert verify_input(signed, 1, spent) == "p2wpkh"
    sig = signed.inputs[0].script_sig[1:]   # one push: DER + hash type
    r, s = ecdsa.der_decode(sig[:-1])
    pub = g_mul(int("bbc27228ddcb9209d7fd6f36b02f7dfa6252af40bb2f1cbc7a557da8027ff866", 16))
    assert ecdsa.verify(pub, legacy_sighash(signed, 0, p2pk, sig[-1]), r, s)


def test_bip143_signed_p2sh_p2wpkh_verifies():
    signed = Tx.from_hex(
        "01000000000101db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a5477010000001716001479091972"
        "186c449eb1ded22b78e40d009bdf0089feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0"
        "d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac02473044022047ac8e878352d3"
        "ebbde1c94ce3a10d057c24175747116f8288e5d794d12d482f0220217f36a485cae903c713331d877c1f64677e3622ad40107268"
        "70540656fe9dcb012103ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a2687392040000")
    spent = [TxOut(10 * COIN, bytes.fromhex("a9144733f37cf4db86fbc2efed2500b4f4e49f31202387"))]
    assert verify_input(signed, 0, spent) == "p2sh-p2wpkh"
    spent_wrong_amount = [TxOut(10 * COIN + 1, spent[0].script_pubkey)]
    with pytest.raises(Exception):
        verify_input(signed, 0, spent_wrong_amount)


# ---------- BIP341 ----------

with open(os.path.join(VEC, "bip341-wallet-test-vectors.json")) as f:
    BIP341 = json.load(f)["keyPathSpending"][0]

KEYPATH_INPUTS = BIP341["inputSpending"]


def _bip341_tx():
    tx = Tx.from_hex(BIP341["given"]["rawUnsignedTx"])
    spent = [TxOut(u["amountSats"], bytes.fromhex(u["scriptPubKey"])) for u in BIP341["given"]["utxosSpent"]]
    return tx, spent


def test_bip341_intermediary_hashes():
    from keyforge.hashes import sha256
    tx, spent = _bip341_tx()
    inter = BIP341["intermediary"]
    import struct
    assert sha256(b"".join(struct.pack("<q", o.value) for o in spent)).hex() == inter["hashAmounts"]
    assert sha256(b"".join(o.serialize() for o in tx.outputs)).hex() == inter["hashOutputs"]


@pytest.mark.parametrize("case", KEYPATH_INPUTS, ids=[str(c["given"]["txinIndex"]) for c in KEYPATH_INPUTS])
def test_bip341_keypath_sigmsg_and_sighash(case):
    tx, spent = _bip341_tx()
    n = case["given"]["txinIndex"]
    ht = case["given"]["hashType"]
    # the vectors print the message with its 0x00 epoch byte in front
    assert "00" + bip341_sigmsg(tx, n, spent, ht).hex() == case["intermediary"]["sigMsg"]
    assert bip341_sighash(tx, n, spent, ht).hex() == case["intermediary"]["sigHash"]


@pytest.mark.parametrize("case", KEYPATH_INPUTS, ids=[str(c["given"]["txinIndex"]) for c in KEYPATH_INPUTS])
def test_bip341_keypath_witness_verifies(case):
    """The expected witness signature verifies, and our checker accepts the input."""
    tx, spent = _bip341_tx()
    n = case["given"]["txinIndex"]
    wit = [bytes.fromhex(w) for w in case["expected"]["witness"]]
    out_key = spent[n].script_pubkey[2:]
    digest = bytes.fromhex(case["intermediary"]["sigHash"])
    assert schnorr.verify(out_key, digest, wit[0][:64])
    tx.inputs[n].witness = wit
    tx.clear_cache()
    assert verify_input(tx, n, spent) == "p2tr"
