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
| `keyfile` | Mode-0600 signer key generation, loading from file or environment, seed wiping |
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

`Manifest::leaf` and `Manifest::proof` return `Result` and fail with a
`manifest.index` field error when the index is at or past the leaf
count. `merkle::proof` and `merkle::proof_from_levels` do the same with
a `merkle.index` field error, including for empty input. A
single-leaf tree has an empty proof. `merkle::verify_inclusion` is
unchanged: it returns `false` for an out-of-range index or an empty
tree.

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

## Signer keys

`keyfile::load` reads a mode-0600 keyfile and refuses group- or
world-accessible files and, on Unix, files owned by a uid other than the
effective uid. `keyfile::load_from_env` reads the same keyfile JSON from a
named environment variable under the same cap and validation; errors name
the variable and never echo its value. Decoded seed copies held by this
crate, the file and serialized buffers, and the keyfile secret string are
wiped after use. The ed25519-dalek signing key keeps its own copy of the
seed while it lives and expands further copies during signing; the host must
protect process memory accordingly. Rotation, revocation by allowlist
removal, and compromise response are operator procedures; see the
`drawproof-server` README.

## Resource ceilings

The size caps in `files` are the enforced ceilings. No separate caps on
entry count `n`, sample count `k`, or receipt count are enforced. The count
ceilings follow from the caps:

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
  77964520 bytes, over the cap, so `Bundle::save` refuses to write it and
  `Bundle::load` rejects such a file. The largest pretty bundle at `n = k`
  holds 49152 sample items.
- Work inside those bounds: derivation to collect `k` distinct indices from
  `n` takes about `n * ln(n)` hash trials at `k = n`; verification adds
  about `k * log2(n)` inclusion hashes and two Ed25519 verifications per
  receipt.

The tracked test `scale_100k_load_build_verify_within_budget` loads a
100000 entry manifest, builds a bundle with `k = 10` and 3 receipts,
verifies it, and asserts the elapsed time stays under 120 s. That bound is
the tracked scale guarantee; this document makes no per-operation time
claim. Operators must keep serialized bundles at or under 64 MiB.
`Bundle::save` refuses a serialization over the cap before writing
anything, and `Bundle::load` rejects larger files, both with a `bundle`
field error. `files::write_atomic` writes output files (bundles,
commitments, receipts, and reports) by writing and syncing a temporary
file in the destination directory, then renaming it over the
destination and syncing the directory on Unix. An existing destination
is replaced atomically; a failed write leaves it unchanged. Key files
are not written this way: they use exclusive create-new.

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
