# scripts

`release-build.sh <tag>` builds the tagged source in a private temporary
directory created with `mktemp -d` (mode 0700). The fixed subpath layout
inside that root is `drawproof-release/src`, with fixed `CARGO_HOME`,
`RUSTUP_HOME`, and target paths under the same root. It builds both binaries
with the committed lockfile and writes their SHA-256 sums to `SHA256SUMS`
beside the binaries. The same lines are printed to stdout.

On success the script copies the binaries, `SHA256SUMS`, and
`SHA256SUMS.asc` when present to `${RELEASE_OUT:-dist}` under the repository
root and creates that directory if needed. Existing files with the same
names are overwritten; unrelated files in the output directory are kept. If
the copy fails the script exits nonzero. The temporary build root is removed
on exit, on success and on failure, after artifacts are copied.

The script refuses to run when the tree has staged or unstaged changes to
tracked files. Untracked files do not block the build. It runs
`cargo test --workspace --locked` in the tagged source before the release
build and stops if any test fails.

Signing is optional. Set `RELEASE_SIGNING_KEY` to the path of an armored
exported private key kept outside the repository, and the script writes a
detached armored GPG signature to `SHA256SUMS.asc`. Set
`RELEASE_SIGNING_PASSPHRASE` if the key has a passphrase. When the variable
is unset the script warns that the release is not signed. When it is set
but `gpg` is missing the script fails instead of skipping signing.

The script needs network access to fetch the pinned Rust toolchain and
crates. Builds run with `SOURCE_DATE_EPOCH=0`, `CARGO_INCREMENTAL=0`, and
`--remap-path-prefix=<build-root>=/build`, so the same tag rebuilt in a
different private root produces the same sums. The tag CI job builds twice
and compares them.
