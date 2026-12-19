#!/bin/sh
# Rebuilds a release tag locally, compares it with the draft release GitHub
# built, and only if both are byte-identical signs SHA256SUMS with GPG,
# uploads SHA256SUMS.asc and publishes the release. The key never leaves
# this machine.
#
# Usage, from the repository root: scripts/sign-release.sh v1.0.0
# Needs git, go, gh and gpg. Key: $SIGNING_KEY, else git config user.signingkey.
set -eu

tag=${1:?usage: scripts/sign-release.sh <tag>}
key=${SIGNING_KEY:-$(git config user.signingkey || true)}
[ -n "$key" ] || { echo "no signing key: set SIGNING_KEY or git config user.signingkey" >&2; exit 1; }

git verify-tag "$tag"

work=$(mktemp -d)
cleanup() { git worktree remove --force "$work/src" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT INT TERM

git worktree add --detach "$work/src" "$tag"

# Same toolchain as CI (setup-go reads go.mod the same way).
gover=$(sed -n 's/^toolchain go//p' "$work/src/go.mod")
[ -n "$gover" ] || gover=$(sed -n 's/^go //p' "$work/src/go.mod")
(cd "$work/src" && GOTOOLCHAIN="go$gover" GOFLAGS= go run ./tools/release "$tag" "$work/local")

gh release download "$tag" --dir "$work/gh"

if ! cmp "$work/local/SHA256SUMS" "$work/gh/SHA256SUMS"; then
	echo "local build differs from the GitHub draft; not signing" >&2
	diff "$work/local/SHA256SUMS" "$work/gh/SHA256SUMS" >&2 || true
	exit 1
fi
if command -v sha256sum >/dev/null; then
	(cd "$work/gh" && sha256sum -c SHA256SUMS)
else
	(cd "$work/gh" && shasum -a 256 -c SHA256SUMS)
fi

gpg --local-user "$key" --armor --detach-sign --output "$work/gh/SHA256SUMS.asc" "$work/gh/SHA256SUMS"
gpg --verify "$work/gh/SHA256SUMS.asc" "$work/gh/SHA256SUMS"

gh release upload "$tag" "$work/gh/SHA256SUMS.asc"
gh release edit "$tag" --draft=false
echo "published $tag"
