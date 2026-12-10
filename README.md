# DrawProof

![license](https://img.shields.io/badge/license-Apache--2.0-blue)
![rust](https://img.shields.io/badge/rust-1.92%2B-orange)
![version](https://img.shields.io/badge/version-0.1.0-green)
![offline](https://img.shields.io/badge/verify-offline-black)

DrawProof makes "we sampled at random" checkable. A data holder commits to every
item hash, waits for two rounds of the public drand beacon, derives the sample
from that randomness, and ships a JSON bundle that an auditor verifies with no
network and no trust in the issuer.

Product implementation around:

> Muhammed Karamuk, Ruben Wolff, *Verifiable Random Sampling of Private Data
> Without a Trusted Single Party*, arXiv:2611.21222, 16 Nov 2026.
> https://arxiv.org/abs/2611.21222
>
> Section and page map: [Paper map](#paper-map).

Independent work. Not affiliated with or endorsed by the authors.

## What it does

- Commits a sorted `(id, sha256)` manifest with an RFC 6962 style Merkle root.
- Pins drand quicknet, verifies its BLS12-381 proof, and enforces the two-round
  delay: selection round equals registration round plus two.
- Derives indices by rejection sampling over the beacon randomness, with no
  modulo bias.
- Records Ed25519 receipts and counts only receipts whose declared signing
  round precedes the selection round. Every receipt in a v2 bundle must also
  carry a valid snapshot of the signer's append-only hash-chained log.
- Accepts an external signer policy at verification time: repeatable
  `--signer` public keys and an optional `--required` threshold. Without a
  policy, verification reports internal consistency only.
- Verifies the bundle offline: beacon proof, commitments, receipts, derivation,
  Merkle inclusion proofs, and sample hashes.
- Produces a one-page HTML audit report with the assumptions and non-goals.

## Quick start

Prerequisites: Rust 1.92 or newer; the repository pins 1.100.0 in
`rust-toolchain.toml`. Network access is needed only for `draw`/`commit`.
Verification is fully offline.

```sh
cargo install --path crates/drawproof --locked
cargo install --path crates/drawproof-server --locked
drawproof keygen --name demo --out signer.key
drawproof draw --manifest examples/manifest.jsonl --k 3 --signer-key signer.key
drawproof verify bundle.json --allow-unpinned
drawproof report bundle.json --out report.html --allow-unpinned
```

`draw` waits for the two-round drand delay, about six to nine seconds. The
bundle contains everything the verifier needs. `signer.key` is written with mode
0600 and is ignored by git. A signer key can also be supplied from an
environment variable (`--key-env` on the server, `--signer-key-env` on
`draw`) holding the keyfile JSON; rotation, revocation by allowlist removal,
and compromise response are covered in the
[signer key custody notes](crates/drawproof-server/README.md#keys).

The quick start signs locally, so `verify` without `--signer` checks internal
consistency and exits 3; `--allow-unpinned` opts into a local-only exit 0. For
independent evidence, pass the expected public keys with `--signer`, as shown
below. Without a policy, the bundle's keys and required count are self-declared.

Use independent signers when the claim must survive the holder:

```sh
drawproof keygen --name signer-a --out signer-a.key
drawproof keygen --name signer-b --out signer-b.key
drawproof commit --manifest examples/manifest.jsonl --k 3 --lead-rounds 10 --out commitment.json
drawproof-server sign --key signer-a.key --commitment commitment.json --log signer-a.log --out receipt-a.json
drawproof-server sign --key signer-b.key --commitment commitment.json --log signer-b.log --out receipt-b.json
drawproof-server audit --key signer-a.key --log signer-a.log
drawproof draw --manifest examples/manifest.jsonl --k 3 --commitment commitment.json \
  --receipt receipt-a.json --receipt receipt-b.json --required 2 --out bundle.json
drawproof verify bundle.json --signer <public-key-a> --signer <public-key-b> --required 2
```

## Trust model

DrawProof verifies that the sample is the deterministic output of the pinned
drand quicknet round over the committed dataset. The security statement assumes:

- Fewer than the threshold of drand quicknet nodes colluded.
- At least the required number of receipt signers observed the commitment before
  the selection round was published, kept their keys secret, and signed honestly,
  including appending to their log before signing each receipt.
- The committed dataset is the dataset the holder disclosed.
- SHA-256 is collision resistant and Ed25519 is unforgeable.

Local signing with `--signer-key` is a demonstration mode, not a trustless
setup: the holder signs its own receipt and synthesises a genesis log entry.
Use independent `drawproof-server` signers and supply their public keys to
`verify` for the stated guarantee.

For each counted receipt, the named signer key signed a statement that the
exact commitment existed at the claimed beacon round in the window before the
selection round, and that the commitment hash was the newest entry of that
signer's append-only hash-chained log at the signed head length carried in
the receipt. Offline verification checks that snapshot: entry hash, head
length, and head signature. It does not check the chain prefix back to
genesis. An auditor checks the prefix only by inspecting the signer's
published log from its genesis with `drawproof-server audit`.

The log gives auditability and exposure only. It does not prove that the
holder registered no other commitments, and no claim of prevention of
dataset-variant cherry-picking is made. An honest signer logs every variant
presented to it, and a bundle for each variant still verifies. The holder
can still disclose only the most favourable variant. What changes is the
evidence: every variant an honest signer timestamped is listed in that
signer's log with its round, so an inspected log shows how many commitments
were timestamped in the window. Log entries are commitment hashes with no
holder identity, so an auditor sees count and timing, not attribution to a
holder or a dataset family.

Publication is an operator procedure, not a protocol feature. Each signer
operator keeps one log per signer key on the signer host, publishes copies
of the log or its signed heads, and independent observers compare signed
heads at the same length to detect a forked log. Without that comparison,
fork detection stays latent. If a log is lost, issued bundles still verify
offline; the audit evidence is gone. Beacon freshness at signing time keeps
the relay lag residual described in the paper map; the log records the
claimed round and does not fix timeliness against a lagging relay.

Bundle format v2 is a hard break. Version 1 bundles and receipts without
log fields are rejected at parse or verification. There is no migration
path and no compatibility mode.

DrawProof does not prove that the dataset is complete or true, does not hide
dataset size or membership, and is not intended for elections, lotteries, or
other legally binding draws without counsel.

## Resource ceilings

File size caps bound the work any input can request. There are no separate
count caps for entries, sample items, or receipts.

| Input | Size cap | Derived ceiling |
|---|---|---|
| Manifest | 64 MiB | Entries are at least `86 + id length` bytes per line including the newline, except the last line. A 1 byte id gives a theoretical maximum of 771366 entries. With decimal ids `0` to `730650`, 730651 entries fit in 67108781 bytes with no trailing newline on the last line. Longer ids reduce the count by the same formula. |
| Bundle | 64 MiB | The sample count equals `k` and `k` must not exceed `n`. A valid bundle with `n = k = 56615` and one receipt fits in compact JSON at 67108276 bytes. The pretty format written by `Bundle::save` expands the same bundle to 77964520 bytes, over the cap, so saving it is refused and loading such a file would be rejected. The pretty format maximum at `n = k` is 49152 sample items. Receipts share the same cap. A minimal compact receipt is 777 bytes. |
| Beacon document | 64 KiB | One beacon proof per bundle. |
| Key, commitment, receipt documents | 4 KiB | One object per file. |

Verification work grows with three quantities: derivation trials (about
`n * ln(n)` SHA-256 trials when `k = n`), inclusion proof hashes (about
`k * log2(n)`), and receipt verifications (two Ed25519 verifications per
receipt). The size caps bound each quantity because every sample item,
proof element, and receipt costs at least the byte counts in the table
above. A tracked timing test, `scale_100k_load_build_verify_within_budget`
in `crates/drawproof-lib/tests/core.rs`, loads a 100000 entry manifest,
builds a bundle with `k = 10` and 3 receipts, and verifies it under a 120 s
internal bound. That test bound is the tracked scale guarantee.

Keep the serialized bundle at or under 64 MiB. `Bundle::save` refuses to
write a serialization over the cap and `Bundle::load` rejects larger files,
both with a `bundle` field error and before any verification work runs.

## Paper map

Paper: arXiv:2611.21222v1, *Verifiable Random Sampling of Private Data Without a
Trusted Single Party* (12 pages, 16 Nov 2026). Page numbers are the arXiv PDF
pages; section numbers match the HTML build. "Partial" means the code checks a
subset; "deviation" means a different construction.

| Paper claim | Section, pages | Code | Status and deviation |
|---|---|---|---|
| Signed commitment to salted item hashes; commitment carries n, reveal rate π, mode, beacon. | §3.1, p. 3 | `commitment.rs`, `manifest.rs` | Deviation: no committer signature; Merkle root over sorted `(id, sha256)`; no salts, π, mode, or beacon fields. |
| Registration with independent servers; server records t_reg, rejects duplicates, applies anchor rule; selection round r = a + 2. | §3.2, p. 4 | `bundle.rs::build`, `receipt.rs`, `log.rs`, `drawproof-server` | Partial: each signer appends every handled commitment to a per-signer hash-chained log before signing and dedups exact repeats; no t_reg, anchor rule, or holder identity. |
| Receipts signed before selection; relying party fixes the required server set. | §3.2, p. 4; §3.4, pp. 4–5; §A.1, p. 8 | `receipt.rs`, `bundle.rs::verify`, `--signer` | Partial: Ed25519 receipts carry a signed log head snapshot and an optional allowlist gates counting; quick start self-signs; no authenticated server clock. |
| Security goals and trust assumptions: beacon threshold, honest required server, no single party. | §2.3–2.4, pp. 2–3 | README trust model, `bundle.rs::verify` | Partial: policy is optional; without `--signer` the result is internal consistency only. |
| Selection: HMAC-SHA256 per-item threshold or batch without replacement; reveal rate π. | §3.3, p. 4; §A.4, p. 9 | `derive.rs::indices` | Deviation: SHA-256 counter rejection over sorted indices; explicit k; no π, mode, HMAC, or batch formula. |
| Offline verify commitment, receipts, beacon, anchor/t_reg, selection, openings. | §3.4, pp. 4–5; §A.5, p. 9 | `bundle.rs::verify`, `beacon.rs::verify`, `merkle.rs::verify_inclusion`, `log.rs` | Partial: checks commitment, receipts including log snapshots, BLS beacon, r = a + 2, selection, inclusion; chain prefix to genesis is checked only by an auditor against the published log; no t_reg, anchor, reveal, or opening checks. |
| Detection probability P_batch and P_item. | §4.1, pp. 4–5; §B.6, p. 11 | - | Not implemented: the report shows counts, not detection probability. |
| Name rule stops repeated commitments; public registration. | §4.2.1, p. 5 | `manifest.rs`, `log.rs` | Deviation: duplicate IDs rejected within one manifest only; signer log dedups an exact commitment hash only; log publication is an operator procedure with no cross-commitment name rule. |
| Server clock trust; required server set. | §B.2, p. 10 | `receipt.rs`, `--signer/--required` | Partial: no wall-clock timestamp; `signed_at_round` is the signer recorded beacon round and equals the log entry round; only allowlisted receipts count toward the threshold. |
| Anchor freshness from relay and local clock; relay lag. | §C.2, p. 11 | `beacon.rs::ensure_fresh`, `wait_for_round` | Partial: default URL checks latest within 4 rounds and refuses when the expected round is uncomputable; no local-clock anchor, relay agreement, or custom-URL freshness. |
| Beacon is replaceable; other randomness sources. | §C.4, p. 12 | `beacon.rs::chain`, `bundle.rs::verify` | Deviation: quicknet only; chain hash and public key pinned. |
| Privacy/refusal: salted commitments, openings, refusal handling. | §B.3, p. 10; §3.1, p. 3 | `manifest.rs`, bundle | Deviation: hashes only; no salts, openings, or refusal workflow; dataset size and metadata visible. |
| Reference implementation and multi-server evaluation. | §5, pp. 5–6; §C.1–C.3, pp. 11–12 | independent Rust | Deviation: not NoCherry; no multi-server or relay evaluation. |

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo test -p drawproof-lib --locked -- --ignored
cargo build --release --locked
pre-commit install
```

CI runs format, clippy with warnings denied, the full test suite, an MSRV
job at Rust 1.92, the markdown policy, a release build, and a gitleaks
secret scan with full history. The
ignored test fetches a live quicknet beacon and runs on demand or on the nightly
job.

## Reproducible release build

The release artifact is built from the tag in a private `mktemp -d`
directory with `--remap-path-prefix` set to `/build`, fixed Cargo and
rustup homes inside that root, and artifacts copied to `dist/`:

```sh
./scripts/release-build.sh v0.1.0
```

The script refuses a dirty tracked tree, runs the test suite in the tagged
source before building, and writes SHA-256 sums for `drawproof` and
`drawproof-server` to `SHA256SUMS` beside the binaries (the same lines are
printed). Set `RELEASE_SIGNING_KEY` to a GPG private key file kept outside
the repository to also produce `SHA256SUMS.asc`; without it the script
warns that the release is not signed. Rebuild the same tag in a fresh
private root to reproduce the hashes. The tag CI job builds twice and
compares the sums.
See [`scripts/README.md`](scripts/README.md).

## Release

The workspace version in `Cargo.toml` is the release version. The git tag
is `vX.Y.Z` with the same number.

1. Start from a clean, tested tree on the pinned toolchain.
2. Run `./scripts/release-build.sh vX.Y.Z`. The script tests the tagged
   source, builds both binaries in a private temporary directory, and
   copies them with `SHA256SUMS` to `dist/` (set `RELEASE_OUT` to choose
   another directory). Set `RELEASE_SIGNING_KEY` to also produce
   `SHA256SUMS.asc`.
3. Write the release notes in the maintainer-local notes file
   (gitignored, never committed), grouped as Added, Changed, Fixed,
   Removed, and Breaking, with PR or issue references. The file stays
   local: only `README.md` and `LICENSE` are tracked markdown, and there
   is no changelog file.
4. On release approval, push the tag and publish the notes as the GitHub
   release body for that tag.

## Documentation

- [`crates/drawproof/README.md`](crates/drawproof/README.md): CLI commands and modes.
- [`crates/drawproof-lib/README.md`](crates/drawproof-lib/README.md): formats and verification rules.
- [`crates/drawproof-server/README.md`](crates/drawproof-server/README.md): receipt signer.
- [`examples/README.md`](examples/README.md): manifest format and synthetic example.
- [`fixtures/README.md`](fixtures/README.md): pinned quicknet beacon fixtures.
- [`scripts/README.md`](scripts/README.md): private-temp release build.

## License

Apache License 2.0. See [LICENSE](LICENSE).
