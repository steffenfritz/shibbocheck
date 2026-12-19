# Proposal

## Why

shibbocheck has no releases yet. Operators need prebuilt binaries for the platforms they run IdPs on, and they need a way to verify that those binaries really come from the maintainer. The signing key MUST NOT be uploaded to GitHub, so GitHub can build but not sign. And signing what GitHub built only proves that GitHub built it, unless the maintainer rebuilds it locally and gets the same bytes.

## What Changes

- New `shibbocheck version` subcommand (also `--version`): prints the version Go stamps into the binary from the git tag.
- New release tool (`tools/release`, Go standard library only) that builds `linux/amd64`, `freebsd/amd64`, `windows/amd64` and `darwin/arm64` reproducibly, packs each into a deterministic archive (`.tar.gz`, `.zip` for Windows) with `README.md` and `LICENSE`, and writes `SHA256SUMS`.
- New GitHub Actions workflow `release.yml`: on a pushed `v*` tag it runs the tests and the release tool and creates a **draft** GitHub release with the archives and `SHA256SUMS`. It holds no signing key.
- New local script `scripts/sign-release.sh`: rebuilds the tag in a clean worktree with the toolchain from `go.mod`, downloads the draft assets, signs only if the local and GitHub `SHA256SUMS` match byte for byte, uploads `SHA256SUMS.asc` (GPG, detached, armored) and publishes the release.
- README: download, verification steps (`gpg --verify`, checksum check) and the release key fingerprint; maintainer release steps.

Out of scope: `.deb`/`.rpm`/FreeBSD `pkg` packages, macOS Developer ID signing and notarization, Linux/Windows ARM builds, Sigstore attestations.

## Capabilities

### New Capabilities
- `release-artifacts`: which platforms are released, archive layout and naming, reproducibility, checksums and the detached signature, and the split between building on GitHub and signing locally.

### Modified Capabilities
- `cli`: adds the `version` subcommand and `--version`.

## Impact

- `cmd/shibbocheck/run.go` and its tests (version output, usage text).
- New `tools/release/` (package main plus test), `scripts/sign-release.sh`, `.github/workflows/release.yml`.
- README and SECURITY.md (verification, key fingerprint), `release-key.asc` (public release key).
- The workflow needs `contents: write` to create the draft release; no other secrets.
