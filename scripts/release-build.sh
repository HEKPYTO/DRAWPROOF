#!/usr/bin/env bash
set -euo pipefail

tag=${1:-v0.1.0}
build=/tmp/drawproof-release
repo=$(git rev-parse --show-toplevel)

if [ -z "$build" ] || [ "$build" = "/" ]; then
    echo "refusing build path: $build" >&2
    exit 1
fi

dirty=$(git -C "$repo" status --porcelain --untracked-files=no)
if [ -n "$dirty" ]; then
    echo "error: refusing release build with dirty tree:" >&2
    printf '%s\n' "$dirty" >&2
    echo "error: commit or stash tracked changes first" >&2
    exit 1
fi

git -C "$repo" worktree remove --force "$build/src" 2>/dev/null || true
rm -rf "$build"
git -C "$repo" worktree prune
mkdir -p "$build"
git -C "$repo" worktree add --detach "$build/src" "$tag"

export CARGO_HOME="$build/cargo"
export RUSTUP_HOME="$build/rustup"
export CARGO_TARGET_DIR="$build/target"
export CARGO_INCREMENTAL=0
export SOURCE_DATE_EPOCH=0
export RUSTFLAGS=
unset RUSTUP_TOOLCHAIN CARGO_ENCODED_RUSTFLAGS

(cd "$build/src" && rustup toolchain install 1.100.0 --profile minimal && rustup run 1.100.0 cargo test --workspace --locked && rustup run 1.100.0 cargo build --release --locked)

cd "$build/target/release"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum drawproof drawproof-server >SHA256SUMS
else
    shasum -a 256 drawproof drawproof-server >SHA256SUMS
fi
cat SHA256SUMS

if [ -z "${RELEASE_SIGNING_KEY:-}" ]; then
    echo "warning: release not signed (RELEASE_SIGNING_KEY unset)" >&2
elif ! command -v gpg >/dev/null 2>&1; then
    echo "error: RELEASE_SIGNING_KEY is set but gpg is not installed" >&2
    exit 1
else
    sign_home=$(mktemp -d)
    trap 'rm -rf "$sign_home"' EXIT
    export GNUPGHOME="$sign_home"
    gpg --batch --import "$RELEASE_SIGNING_KEY"
    gpg --batch --yes --pinentry-mode loopback --passphrase "${RELEASE_SIGNING_PASSPHRASE:-}" --detach-sign --armor --output SHA256SUMS.asc SHA256SUMS
fi
