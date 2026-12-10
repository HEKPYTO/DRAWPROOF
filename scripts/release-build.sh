#!/usr/bin/env bash
set -euo pipefail

tag=${1:-v0.1.0}
repo=$(git rev-parse --show-toplevel)
build_root=$(mktemp -d)
build="$build_root/drawproof-release"
sign_home=""
release_out=${RELEASE_OUT:-dist}
case "$release_out" in
    /*) ;;
    *) release_out="$repo/$release_out" ;;
esac

if [ -z "$build_root" ] || [ "$build_root" = "/" ]; then
    echo "refusing build path: $build_root" >&2
    exit 1
fi

cleanup() {
    if [ -n "$sign_home" ] && [ -d "$sign_home" ]; then
        rm -rf "$sign_home"
    fi
    if [ -n "$build_root" ] && [ "$build_root" != "/" ] && [ -d "$build_root" ]; then
        git -C "$repo" worktree remove --force "$build/src" 2>/dev/null || true
        git -C "$repo" worktree prune 2>/dev/null || true
        rm -rf "$build_root"
    fi
}
trap cleanup EXIT

dirty=$(git -C "$repo" status --porcelain --untracked-files=no)
if [ -n "$dirty" ]; then
    echo "error: refusing release build with dirty tree:" >&2
    printf '%s\n' "$dirty" >&2
    echo "error: commit or stash tracked changes first" >&2
    exit 1
fi

mkdir -p "$build"
git -C "$repo" worktree add --detach "$build/src" "$tag"

export CARGO_HOME="$build/cargo"
export RUSTUP_HOME="$build/rustup"
export CARGO_TARGET_DIR="$build/target"
export CARGO_INCREMENTAL=0
export SOURCE_DATE_EPOCH=0
export RUSTFLAGS="--remap-path-prefix=$build_root=/build"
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
    export GNUPGHOME="$sign_home"
    gpg --batch --import "$RELEASE_SIGNING_KEY"
    gpg --batch --yes --pinentry-mode loopback --passphrase "${RELEASE_SIGNING_PASSPHRASE:-}" --detach-sign --armor --output SHA256SUMS.asc SHA256SUMS
fi

mkdir -p "$release_out"
cp drawproof drawproof-server SHA256SUMS "$release_out/"
if [ -f SHA256SUMS.asc ]; then
    cp SHA256SUMS.asc "$release_out/"
fi
echo "release artifacts copied to $release_out"
