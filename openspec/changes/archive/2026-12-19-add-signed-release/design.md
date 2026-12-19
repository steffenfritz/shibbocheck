# Design

## Context

See proposal.md for why. Constraints: standard library only, the maintainer signs with the GPG key used for commits (OpenPGP, on the maintainer's Mac), and the key never leaves that machine. Since Go 1.24, `go build` stamps the main module version from the git tag of a clean checkout (`v1.0.0`; `+dirty` or a pseudo-version otherwise), readable via `runtime/debug.ReadBuildInfo` and, for a built file, `debug/buildinfo.ReadFile`. `go.mod` pins `go 1.27.5`; there is no `toolchain` line.

## Goals / Non-Goals

**Goals:**
- One build path, used by CI and by the maintainer, so a local rebuild can prove the GitHub build.
- A signature that covers all archives in one file.

**Non-Goals:**
- Signing individual binaries, Authenticode, Apple notarization.
- Automating the tag push or the release notes.

## Decisions

### One Go release tool for CI and local rebuild
`go run ./tools/release <tag> <outdir>` builds all four targets, packs them and writes `SHA256SUMS`. CI and `scripts/sign-release.sh` both call it. Alternatives: goreleaser (an external dependency, and its archives would have to be matched by a second local build path), or shell plus `tar`/`zip` (GNU and BSD tar produce different bytes, and file mtimes, uid and gid leak in).

The tool controls every input that changes bytes:
- `go build -trimpath` with an explicit environment: `CGO_ENABLED=0`, `GOOS`, `GOARCH`, `GOAMD64=v1`, `GOARM64=v8.0`, `GOFLAGS=` (empty), so user settings cannot leak in. The darwin/arm64 binary gets the ad-hoc signature the Go linker always adds, which is deterministic.
- Archive entries: fixed order (directory, binary, `README.md`, `LICENSE`), modes `0755` and `0644`, uid/gid 0, no user or group names, USTAR format, and mtime set to the commit time (`vcs.time` from the built binary's build info). gzip header without name and with mtime 0. Zip entries use Deflate with `Modified` set to the commit time.
- `SHA256SUMS` is sorted by file name, written with two spaces between hash and name and LF line endings.

The tool fails, before writing `SHA256SUMS`, when the version in any built binary is not exactly `<tag>`. That one comparison catches dirty worktrees (`+dirty`), untagged commits (pseudo-version) and a tag argument that does not match. The output directory must not exist yet (`os.Mkdir`), so no stale files end up in the upload.

### Toolchain pinning
CI uses `actions/setup-go` with `go-version-file: go.mod`, which installs exactly `1.27.5`. The script sets `GOTOOLCHAIN=go<version>`, taking the `toolchain` line from `go.mod` if there is one and the `go` line otherwise, so a newer local Go downloads the matching toolchain (checked against the Go checksum database). The Go version is part of the build info, so a mismatch shows up as a hash difference instead of going unnoticed.

### Draft release on GitHub, publish only after signing
`release.yml` runs on `push: tags: ['v*']`, with workflow permissions `contents: read` and `contents: write` only on the release job. Steps: checkout (`persist-credentials: false`), setup-go, `go vet ./...`, `go test ./...`, the release tool, `gh release create "$TAG" --draft --verify-tag dist/*`. No secrets besides `GITHUB_TOKEN`. Draft rather than pre-release: a draft is not visible to the public and has no unsigned public window. This also works with GitHub's immutable releases, which lock assets only on publish.

### Local signing script
`scripts/sign-release.sh <tag>` (POSIX sh, needs git, go, gh, gpg; runs on macOS, Linux and FreeBSD):
1. `git verify-tag <tag>`: release tags must be signed (`git tag -s`), so a tag moved by someone else is noticed.
2. `git worktree add --detach` of the tag into a temporary directory; build there with the release tool. A worktree is clean by construction, independent of the maintainer's working state.
3. `gh release download <tag>` into a second temporary directory.
4. `cmp` of both `SHA256SUMS`, then a checksum check of the downloaded archives (`sha256sum -c`, or `shasum -a 256 -c` where `sha256sum` is missing).
5. `gpg --armor --detach-sign` of the downloaded `SHA256SUMS`, with key `$SIGNING_KEY` or else `git config user.signingkey`.
6. `gh release upload` of `SHA256SUMS.asc`, then `gh release edit --draft=false`.
7. A `trap` removes the worktree and the temporary directories, also on failure.

Any failed step stops the script (`set -eu`) before signing or publishing.

### Version subcommand
`run()` handles `version` and `--version` next to `help`: `debug.ReadBuildInfo()`, print `shibbocheck <Main.Version>`, or `(devel)` if it is empty. No `-ldflags -X`, so nothing extra has to match between CI and the local build.

## Risks / Trade-offs

- [Shallow CI checkout without the tag, so the version is a pseudo-version] → `actions/checkout` fetches the pushed tag ref. The version check in the tool fails loudly if not, and a test tag run (task 4) confirms it.
- [`gh release download` and drafts] → gh resolves drafts by tag name for authenticated owners. Confirmed in the end-to-end run.
- [Go changes its compressor or linker output between versions] → harmless, because both sides use the exact same toolchain.
- [The maintainer's key is the only root of trust] → public key in `release-key.asc` (exported from the maintainer's keyring, only this key), fingerprint in README and SECURITY.md, so users compare it via a second channel. Key loss means a new key and a signed transition note, out of scope here.
- [macOS Gatekeeper blocks a browser-downloaded binary that is not notarized] → README: `xattr -d com.apple.quarantine shibbocheck`, or download with curl.

## Migration Plan

None. This is the first release. Rollback: delete the draft and the tag.
