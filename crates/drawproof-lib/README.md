# drawproof-lib

Core library behind the `drawproof` and `drawproof-server` binaries.

## Modules

| Module | Responsibility |
|---|---|
| `manifest` | Parse JSONL entries, validate unique ids and 32-byte hashes, sort by id, build leaves and root |
| `merkle` | RFC 6962 leaf and node hashing, root, inclusion proof, proof verification |
| `commitment` | Canonical commitment bytes, SHA-256, random nonce |
| `derive` | Rejection-sampled indices from beacon randomness, root, `n`, and `k` |
| `receipt` | Ed25519 receipt message, signing, verification, commitment binding |
| `log` | Per-signer append-only hash-chained log: genesis, entry and head hashes, head signing, snapshot checks, chain audit |
| `keyfile` | Mode-0600 signer key generation and loading |
| `beacon` | Pinned quicknet chain, relay fetch, BLS verification, round wait |
| `bundle` | Build, serialize, and verify the complete receipt bundle |
| `report` | Self-contained HTML audit report with escaped fields |

## Canonical commitment

The exact bytes signed by every receipt are:

```
drawproof/v1
root=<64 lowercase hex>
n=<decimal>
k=<decimal>
round=<decimal>
nonce=<64 lowercase hex>
```

No trailing newline. `root` and `nonce` must be lowercase canonical hex. The
canonical bytes are the only representation accepted by the verifier.

## Merkle leaves

A manifest leaf hashes:

```
SHA256(0x00 || "drawproof/v1/item" || u32be(id length) || id || item hash)
```

Internal nodes hash `SHA256(0x01 || left || right)`. The tree uses the RFC 6962
split rule: the largest power of two strictly smaller than the number of leaves.

## Derivation

For attempt counter `i`, starting at zero:

```
seed = SHA256("drawproof/v1" || randomness || root || u64be(i))
u    = first 8 bytes of seed, big-endian
limit = floor(2^64 / n) * n
accept when u < limit, index = u mod n, then reject duplicates
```

The counter advances on every attempt. Accepted indices preserve draw order.
`k` must be positive and must not exceed `n`.

## Receipt message

```
drawproof/v2/receipt
server=<name>
signed_at_round=<decimal>
log_index=<decimal>
log_prev_hash=<64 lowercase hex>
log_entry_hash=<64 lowercase hex>
<canonical commitment bytes>
```

A receipt carries the server name, public key, signature, signing round, the
commitment SHA-256, and a log snapshot: entry index, previous hash, entry
hash, head length, head hash, and head signature. The head signature covers
`drawproof/v2/log-head` over the server name, head length, and head hash.
`commitment.round <= signed_at_round < selection round` still decides
timeliness, and the log entry round equals `signed_at_round`. The verifier
requires at least `required` timely, distinct server keys.

## Signer log

Each signer keeps one append-only log of JSON lines. The genesis hash is
SHA-256 of `drawproof/v2/log-genesis` with the server name and public key.
Each entry hash is SHA-256 of `drawproof/v2/log-entry` with the server name,
index, signing round, commitment SHA-256, and previous hash, so entries
chain to genesis. At issuance the head length is the entry index plus one
and the head hash is the entry hash. Offline verification checks only that
snapshot against the receipt fields. Checking the prefix back to genesis
needs the published log and is the auditor operation (`log::audit`, exposed
by `drawproof-server audit`): it recomputes every link and can check a
supplied signed head.

## Bundle verification

`bundle::verify` checks, in order: version, pinned chain identity, commitment
canonicality, beacon round relation, BLS proof, randomness, sample length,
derived indices, inclusion proofs, receipt threshold, distinct keys, timely
signing, and a valid log snapshot on every receipt present, counted or not.
Bundle version `drawproof/v2` is required; v1 bundles fail closed. Every
error names the failed field. No network call occurs.

Input caps: bundles and manifests 64 MiB; key files, commitments, and receipts
4 KiB. The bundle cap bounds the sample and proof work a hostile file can
request.

## Resource ceilings

The size caps in `files` are the enforced ceilings. No separate caps on
entry count `n`, sample count `k`, or receipt count are enforced, because
the measured worst cases inside the size caps stay seconds-scale in release
builds (see below). The count ceilings follow from the caps:

- Manifest lines are at least `86 + id length` bytes including the newline
  (the last line needs none), so `n` is at most the 64 MiB cap divided by
  that line size. The theoretical maximum at 1 byte ids is 771366 entries.
  With decimal ids from `0` to `730650`, the largest constructible manifest
  has 730651 entries in 67108781 bytes.
- A compact sample item with an empty proof is at least 115 bytes. Each
  proof element adds 66 bytes plus a comma. A compact receipt is at least
  777 bytes with a 1 byte server name and 1 digit round fields, and 791
  bytes for a typical receipt. The bundle overhead with empty sample and
  receipts is 680 bytes in compact form with 1 digit numbers.
- At `n = k` with one receipt, the largest valid compact bundle holds
  56615 sample items in 67108276 bytes. Its pretty serialization is
  77964520 bytes, over the cap, so `Bundle::save` output at that size would
  be rejected by `Bundle::load`. The largest pretty bundle at `n = k` holds
  49152 sample items.
- Work inside those bounds: derivation to collect `k` distinct indices from
  `n` takes about `n * ln(n)` hash trials at `k = n`; verification adds
  about `k * log2(n)` inclusion hashes and two Ed25519 verifications per
  receipt.

Measured on the development machine in release builds, medians of 5 runs
under load averages between about 5 and 9: parsing and building Merkle
levels for 100000 entries took about 29 ms, building a `k = 10`, 3 receipt
bundle about 1.8 ms, and verifying it about 1.7 ms. Derivation at
`k = n = 100000` took about 63 ms, and building all 100000 proofs about
339 ms in a single run. Parsing a cap-sized 730651 entry manifest took
about 221 ms. Verifying the largest valid compact sample bundle (56615
items, one receipt) took about 547 ms, and verifying a 10000 receipt bundle
took about 796 ms, extrapolating linearly to about 7 s at the roughly
86000 receipts a minimal bundle could hold. The tracked test
`scale_100k_load_build_verify_within_budget` guards the 100000 entry scale
with a 120 s bound, which is over 100 times the debug build time observed
locally (about 1 s). Operators must keep serialized bundles at or under
64 MiB; `Bundle::load` rejects larger files with a `bundle` field error
before verification.

The bundle's own signer keys and required count are self-declared.
`bundle::verify` takes the expected Ed25519 public keys and an optional
threshold; at least one key is required, and only allowlisted keys count
toward the threshold. It returns a `VerifiedBundle` only when the policy is
met. `bundle::verify_unpinned` checks internal consistency only and returns
an `UnpinnedBundle`: receipts may be self-signed and are not independent
evidence.

## Test

```sh
cargo test -p drawproof-lib --locked
cargo test -p drawproof-lib --locked -- --ignored
```
