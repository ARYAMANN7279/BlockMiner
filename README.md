# blockminer

Build, validate and mine a Bitcoin block from a mempool, in plain Python (standard library only).

Work in progress. Plan: load a folder of transactions, reject the invalid ones with a reason, pick the most profitable set with ancestor fee rates, build the coinbase, and grind the nonce.

MIT license.
