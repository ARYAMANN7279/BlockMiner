# BlockMiner

Build, validate and mine a Bitcoin block from a mempool, in plain Python (standard library only).

## Status

- Transactions: legacy and segwit parsing, txid, wtxid, weight.
- Signature hashes: legacy, BIP143 and BIP341, tested on Bitcoin Core's `sighash.json` and the BIP vectors.
- Validation: structure, amounts, finality, BIP68, coinbase maturity, sigops, real signature checks for P2PKH, P2SH-P2WPKH, P2WPKH and P2TR key path, conflicts.
- Selection: Bitcoin Core's ancestor fee rate method, so child pays for parent works. A naive fee rate baseline is kept for comparison.
- Coinbase with the BIP34 height and the BIP141 witness commitment, merkle root.
- `sample_mempool/`: a deterministic sample made with test keys, with planted invalid transactions.

Next: headers and proof of work, a header chain checker, full blocks and a command line.

```bash
python3 -m pytest -q
```

Built on `keyforge/`, my from-scratch secp256k1 / BIP32 / address library, vendored here.

MIT license.
