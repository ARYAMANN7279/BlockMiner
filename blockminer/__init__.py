"""blockminer: build, mine and check Bitcoin blocks from a mempool.

Modules:
  encoding   compact size ints and a byte reader
  tx         transaction parse/serialize, txid, wtxid, weight
  script     tiny script helpers (pushes, script numbers, sigop count)
  sighash    legacy, BIP143 and BIP341 signature hashes
  mempool    load a folder of JSON or raw hex transactions
  validate   consensus and policy checks, signature checks
  selection  ancestor fee rate block template and a naive baseline
  coinbase   subsidy, BIP34 height, BIP141 witness commitment
  merkle     merkle root with the duplicate-last rule
  header     80-byte header, nBits <-> target, proof of work
  chain      header chain validation (links, PoW, retarget, MTP)
  block      assemble a block, parse it, save it as JSON, check it against consensus rules
  samplegen  deterministic sample mempool made with test keys
"""

__version__ = "1.0.0"
