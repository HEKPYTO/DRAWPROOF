# drawproof-server

Minimal receipt signer for one independent party. Each signer keeps one
append-only hash-chained log and appends to it before signing a receipt.

## Install

```sh
cargo install --path . --locked
```

## Sign a commitment

```sh
drawproof-server sign --key signer.key --commitment commitment.json --log signer.log --out receipt.json
```

`--log` is required. There is no unlogged signing path. The signer:

1. Loads the key from a file or the environment and rejects
   group- or world-accessible modes and a wrong file owner on Unix.
2. Parses and validates the commitment.
3. Fetches and verifies the latest drand quicknet beacon.
4. Refuses when the selection round is published, including a direct check that
   the round is not yet fetchable, and refuses when the latest round predates
   the commitment round. Refusals happen before the log is touched, so a
   refused signing writes no log entry and no receipt.
5. Takes the log lock (a `signer.log.lock` directory beside the log; signing
   waits up to five seconds for it and then refuses).
6. Reads and validates the whole log chain and scans it for the commitment
   hash. A partial last line or any chain break refuses signing and leaves
   the log unchanged. Signing never repairs a corrupt log.
7. Appends the entry for a new commitment hash, syncs the log file and its
   directory, and only then signs the receipt and writes it. For a hash
   already in the log, the signer writes no new entry and reissues a receipt
   against the existing entry. A crash after the append step leaves an
   orphan entry and no receipt; a retry reissues against that entry.

The `signed_at_round` field records the verified round at signing time and
equals the log entry round. A verifier only counts receipts with
`signed_at_round` below the selection round, and every receipt in a v2 bundle
must carry a valid log snapshot. The signer also fetches the selection round
directly and refuses if it already exists. With the default endpoint, the
latest round must be within four rounds of the local clock. A relay can
withhold data, but it cannot forge the BLS proof; a custom mirror is the
operator's trust choice. A custom `--beacon-url` must use https. The signer
follows no redirects and takes no proxy from the environment, so an operator
behind a proxy gets no proxy routing for beacon fetches. Plain http is
accepted only for a literal loopback address, for a local stub. That relay
lag residual is unchanged by the log.

Exit codes: `0` on success, `1` on refusal, corrupt or locked log, or input
failure, and `2` on a usage error such as a missing `--log`.

## Audit a log

```sh
drawproof-server audit --key signer.key --log signer.log
drawproof-server audit --key signer.key --log signer.log --head head.json
```

Audit checks the genesis binding for the key name and public key, every
monotonic index, every previous-hash link, and every entry hash. Exit is `1`
naming the first bad entry on failure. With `--head`, the file must hold one
JSON object with `len`, `head_hash`, and `signature` copied from a receipt at
the log tip, and audit also checks that the head matches the final entry and
that its signature verifies under the key. Without `--head`, audit validates
the chain and prints the final head length and hash. Audit signs nothing.

## Log custody and publication

- One log file per signer key, on the signer host. A new key needs a new log
  file, because the genesis hash binds the server name and public key.
- The log is created with mode 0600 on Unix. It grows without bound by
  design; retention is the life of the evidence. Signing reads the whole log,
  so holders should present commitments with `--lead-rounds` comfortably in
  the future.
- Signing cost grows linearly with log length. Signing reads, parses, and
  audits every entry before appending, so validation work per signing is
  proportional to the entry count. Each entry is about 228 bytes on disk
  for a typical server name and index width (227 bytes of JSON plus the
  newline at a 4 digit index), so log size and validation work grow
  together. The `audit` command validates the chain twice, once while
  reading and once for the report. An operator who expects high volume
  should rotate to a new signer key and log per signing window (a new key
  needs a new log, because the genesis hash binds the key) and keep the
  archived key and log as the evidence for its window. Beacon fetches and
  the append sync are constant per signing and are not part of the linear
  term.
- Publication is operator procedure. Publish log copies or signed heads where
  relying parties and independent observers can collect them. Comparing
  signed heads at the same length from different observers is how a forked
  log is detected: two different head hashes at one length under one key is
  equivocation evidence. This code publishes nothing over a network.
- The log lock is a directory. If a signer crashes, the directory remains.
  Remove it only when no signer is running, then audit the log before
  resuming. Never remove it to hurry a running signer.
- Recovery from corruption: signing refuses and writes nothing. The operator
  truncates the log to the last good line, reruns audit, and only then
  resumes signing. Entries after the truncation point, and any receipts
  issued against them, are not covered by the recovered chain.
- If a log is lost, issued bundles still verify offline from their receipt
  signatures. The audit evidence is what is lost, and a restarted log reuses
  the deterministic genesis for the same name and key.

## Keys

```sh
drawproof keygen --name signer-a --out signer-a.key
```

Keys are generated by the client binary, written with mode 0600, and never
overwritten. Publishing the public key is safe; the secret key must stay
private. The server supports one key per invocation.

On Unix the loader refuses a keyfile that is group- or world-accessible and
refuses a keyfile owned by a different user than the effective uid. The
owner check is strict by design: root cannot load another user's keyfile.
Run the signer as the key owner.

A container or secret manager can supply the key through the environment
instead of a file. The variable holds the full keyfile JSON text, the same
format `keygen` writes, and the same validation and size cap apply:

```sh
export SIGNER_KEY="$(cat signer-a.key)"
drawproof-server sign --key-env SIGNER_KEY --commitment commitment.json --log signer-a.log --out receipt-a.json
drawproof-server audit --key-env SIGNER_KEY --log signer-a.log
```

The platform secret store should inject the variable directly in
production. `--key-env` and `--key` conflict; give exactly one. Errors name
the variable and never print its value. Treat the signer process environment
as secret material: anyone who can read it, or the process memory, holds the
signer key. Seed copies inside the library are wiped after use, but the
signing library keeps its own key copy while signing runs, so host or memory
disclosure stays a custody risk outside what this code can control. There is
no passphrase-encrypted keyfile format and no built-in KMS, HSM, or PKCS11
signer. Operators who need hardware custody keep the key in external custody
and adapt the hosting around the signer process. Backups of the keyfile
belong in encrypted operator custody, never in version control, tickets, or
chat.

### Rotation and revocation

Rotate on a schedule and immediately on suspected compromise:

1. Generate a new key with `drawproof keygen` and publish its public key to
   relying parties out of band.
2. Update every verifier allowlist (`verify --signer`) to add the new public
   key.
3. Start a new log for the new key. A new key needs a new log file because
   the genesis binds the server name and public key.
4. Receipts signed by the old key stay verifiable while its public key stays
   in allowlists. Remove the old public key from every allowlist to revoke
   it. There is no protocol revocation list; allowlist removal is the
   revocation lever.

### Compromise response

Assume anyone holding the secret could have forged receipts from the moment
of compromise onward. Rotate as above and remove the compromised public key
from every allowlist. Audit the signer log for the compromise window: the
log records every commitment the honest signer appended before signing, so
compare its entries and rounds against the requests the operator actually
handled. Forged receipts may exist outside the log because a thief can sign
without appending; the log bounds what the honest signer did, not what the
thief did.

## Tests

```sh
cargo test -p drawproof-server --locked
```
