# BlockMiner

Build, validate and mine a Bitcoin block from a mempool, in plain Python (standard library only).

It reads a folder of transactions, throws out the invalid ones with a reason, picks the most profitable set with Bitcoin Core's ancestor fee rate method (so child pays for parent works), builds the coinbase with the BIP34 height and the BIP141 witness commitment, computes the merkle root, grinds the nonce until the header hash is below the target, and saves the block as JSON (a summary, the header and the full serialized block in hex). A separate verifier parses a mined block back and checks it against the consensus rules.

It can also check a header chain against mainnet consensus rules, and it is tested on real mainnet headers and blocks and on the official BIP and Bitcoin Core vectors.

All keys are public test keys (regtest). Nothing here touches real funds.

## Run

Tested on Python 3.14. Nothing to install (pytest only for the tests).

```
python3 cli.py mine sample_mempool --height 880000 --out block.json
python3 cli.py verify block.json sample_mempool --height 880000
python3 cli.py validate-headers vectors/mainnet_headers.json
python3 cli.py stats sample_mempool
python3 cli.py check-block vectors/block_699998.hex --height 699998
python3 cli.py gen-sample /tmp/my_mempool --seed 1
python3 -m pytest -q
```

`mine` options: `--time`, `--mtp` (median time past of the previous block, for time locks), `--prev` (previous block hash), `--target` (default `0000ffff00...00`, nBits `0x1f00ffff`, an easy demo target in the spirit of regtest's low difficulty), `--payout-script`, `--allow-unverified` (accept script types whose signatures this tool does not check). Every command prints JSON; errors are JSON on stderr with exit code 1, a failed check exits with 2.

## Input format

A folder with any mix of:

- `<txid>.json`, the full form (Esplora style JSON, the transaction format of the public Esplora API): `version`, `locktime`, `vin` (`txid`, `vout`, `prevout {scriptpubkey, scriptpubkey_type, value}`, `scriptsig`, `witness`, `sequence`), `vout` (`scriptpubkey`, `value`), and `hex`, the raw transaction. If both fields and `hex` are present they must describe the same transaction (else `json-hex-mismatch`).
- the short form `{"hex": ..., "prevouts": [{"value", "scriptpubkey"}]}`.
- `*.hex`, one raw transaction per line. Prevouts come from parents in the folder or from `utxos.json`.
- `utxos.json` (optional), the confirmed UTXO set with heights. With it, an input that is in neither the UTXO set nor the mempool is `missing-input`, coinbase maturity is checked and BIP68 height locks use real coin heights. Without it, embedded prevouts are trusted.

## Output format (`block.json`)

`mine` saves one JSON object:

```
height, hash, prev_hash, merkle_root, time, bits, nonce   header fields (hashes in display order)
tx_count, weight, fees, coinbase_value                    summary
txids                                                     block order, coinbase first, display order
header_hex                                                the 80-byte header
block_hex                                                 the full serialized block, with witnesses
```

`verify` reads `block_hex` (or a file holding a raw block in hex), parses it and checks it against the consensus rules and the validated mempool: proof of work and nBits, one coinbase and it comes first, every transaction valid and byte identical to the mempool copy, parents before children, no duplicates, merkle root, BIP34 height, coinbase value, witness commitment, weight and sigops.

## Results (sample mempool, height 880,000)

Sample: 338 transaction JSON files (one planted with fields that disagree with its hex), `raw_txs.hex` with 6 raw transactions, `utxos.json` with 384 confirmed UTXOs. Valid transactions weigh 6.66 M weight units, so 1.67 blocks worth.

| | |
|---|---|
| loaded / load errors | 343 / 1 (`json-hex-mismatch`) |
| valid | 321 |
| rejected | 22: bad-signature 4, double-spend 3, overspend 3, missing-input 3, non-final 3, invalid-parent 2, non-bip68-final 1, oversize 1, negative-output 1, premature-coinbase-spend 1 |
| ancestor fee rate template | 295 txs, 8,780,548 sats fees, 3,998,921 WU of txs |
| naive fee rate baseline | 285 txs, 8,327,236 sats fees, 3,995,551 WU |
| gain | +453,312 sats (+5.44 %) from CPFP packages the baseline cannot see |
| block weight | 3,999,909 of 4,000,000 WU (99.998 %) |
| fees captured | 83.7 % of all valid fees using 60 % of the valid weight |
| coinbase | 321,280,548 sats = 3.125 BTC subsidy + fees |
| proof of work | 48,686 nonces, 0.06 s, hash `000083a4...b8dc` below `0000ffff...` |

On 40 random small mempools (9 txs with dependencies each) the template was compared with a brute force optimum: it hit the optimum in 34 of 40, averaged 97.8 % of it, and was always parents first. The naive baseline averaged 75.5 % (`tests/test_bm_selection.py`, seed 7).

## Tests

`python3 -m pytest -q`: 986 tests pass in about 20 s (677 for blockminer, 309 for the vendored keyforge).

| Vector set | Source | What is checked |
|---|---|---|
| 500 legacy sighash cases | Bitcoin Core `src/test/data/sighash.json` | `legacy_sighash`, all hash types, OP_CODESEPARATOR, SINGLE bug |
| 13 BIP143 examples | `bip-0143.mediawiki` | sighash of P2WPKH, P2SH-P2WPKH, P2WSH (codeseparator, SINGLE out of range, ANYONECANPAY), 6-of-6 with all 6 types, no FindAndDelete; full preimage; signed txs verify |
| BIP341 key path, 7 inputs | `bip-0341/wallet-test-vectors.json` | SigMsg, sighash, intermediary hashes, given witness verifies |
| 17 compact target cases | Bitcoin Core `arith_uint256_tests.cpp` | nBits decode/encode, negative and overflow |
| 2,041 mainnet headers | mempool.space API | genesis, the full window 30239 to 32260 (first retarget at 32256), a 2026 retarget at 979776 |
| 4 mainnet blocks | mempool.space API | blocks 170, 100000, 100014 (7 txs, odd count), 699998 (segwit, 213 txs): hash, merkle root, size, weight, witness commitment, BIP34 height |

The header test also shows the Core off by one: at 32256 the real nBits `0x1d00d86a` comes out only when the timespan starts at block 30240 (2015 intervals); starting at 30239 gives a different value.

Real data is cached in `vectors/` (sources in `vectors/SOURCES.txt` and inside the JSON files); `scripts/fetch_vectors.py` refetches it read-only. Tests never use the network.

## Design

| Module | Job |
|---|---|
| `encoding.py` | CompactSize ints (canonical only), bounds checked byte reader |
| `tx.py` | legacy + BIP144 segwit parse/serialize, txid, wtxid, weight, vsize |
| `script.py` | push parsing, script numbers, BIP34 height push, legacy sigop count |
| `sighash.py` | legacy SignatureHash (with the SIGHASH_SINGLE bug and OP_CODESEPARATOR removal), BIP143, BIP341 |
| `mempool.py` | folder loader (JSON full/short form, raw hex, UTXO set) |
| `validate.py` | structure, amounts, finality (BIP113), BIP68, coinbase maturity, sigops, signatures, conflicts |
| `selection.py` | ancestor fee rate selection (Core's addPackageTxs) and the naive baseline |
| `coinbase.py` | subsidy, coinbase with BIP34 height, BIP141 witness commitment |
| `merkle.py` | merkle root with the duplicate last rule, CVE-2012-2459 mutation check |
| `header.py` | 80-byte header, nBits <-> target (Core's SetCompact/GetCompact), nonce loop |
| `chain.py` | header chain rules: PoW, links, retarget with the off by one, MTP, future time, versions |
| `block.py` | block parse/assemble, save/load as JSON, consensus verifier for a mined block |
| `samplegen.py` | deterministic sample mempool with planted invalid transactions |

Validation runs parents before children (topological order), so a child of a rejected transaction is rejected as `invalid-parent`. Signatures are really checked for P2PKH, P2SH-P2WPKH, P2WPKH and P2TR key path (low S required, compressed keys for segwit v0). Two valid transactions that spend the same output: the one with the higher fee rate stays, the other and its descendants are dropped.

Selection keeps, for every transaction, the fee and weight of its "package": itself plus its unconfirmed ancestors not yet in the block. It takes the best package by fee per weight unit, adds it parents first, then subtracts what was added from the packages of its descendants and pushes them back on the heap. The coinbase weight, header and tx count are reserved first, and the block sigop limit (80,000) is enforced too.

## Built on keyforge

Hashes, secp256k1, ECDSA, Schnorr and addresses come from keyforge, my from-scratch secp256k1 / BIP32 / address library. It is vendored in `keyforge/` with its own tests, so this repo runs on its own.

## Limits

- Signature checks cover P2PKH, P2SH-P2WPKH, P2WPKH and P2TR key path. P2SH multisig, P2WSH and taproot script path are `unsupported-script` unless `--allow-unverified`. There is no general script interpreter.
- BIP68 time locks need the coin's median time past; without it (no `utxos.json` entry) they are skipped.
- Conflict resolution is greedy by fee rate, not full RBF rules (BIP125).
- Selection is greedy like Core; it is not an optimal knapsack.
- The PoW check accepts hash <= target (Core's rule); "below the target" in casual descriptions differs only at exact equality.

## License

MIT, see `LICENSE`.
