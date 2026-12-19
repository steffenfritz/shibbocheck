# release-artifacts Specification

## Purpose

Defines the published release of shibbocheck: which platforms get prebuilt archives, how they are built reproducibly, and how users verify them against the maintainer's signature, which is made locally and never on GitHub.

## Requirements

### Requirement: Release platforms
Every release SHALL contain one archive each for `linux/amd64`, `freebsd/amd64`, `windows/amd64` and `darwin/arm64`, and no other platforms. Binaries SHALL be statically linked (no cgo).

#### Scenario: Release assets
- **WHEN** the release for tag `v1.0.0` is built
- **THEN** the assets are `shibbocheck_v1.0.0_linux_amd64.tar.gz`, `shibbocheck_v1.0.0_freebsd_amd64.tar.gz`, `shibbocheck_v1.0.0_darwin_arm64.tar.gz`, `shibbocheck_v1.0.0_windows_amd64.zip` and `SHA256SUMS`

### Requirement: Archive content
Each archive SHALL contain one top-level directory named like the archive without extension, holding the binary (`shibbocheck`, or `shibbocheck.exe` on Windows), `README.md` and `LICENSE`.

#### Scenario: Unpacked Linux archive
- **WHEN** a user unpacks `shibbocheck_v1.0.0_linux_amd64.tar.gz`
- **THEN** they get `shibbocheck_v1.0.0_linux_amd64/` with an executable `shibbocheck`, `README.md` and `LICENSE`

### Requirement: Version matches tag
The binaries in a release SHALL report exactly the release tag via `shibbocheck version`. A build from a dirty or untagged checkout SHALL NOT produce release assets.

#### Scenario: Dirty worktree
- **WHEN** the release tool runs in a checkout with uncommitted changes or without a tag on HEAD
- **THEN** it fails without writing `SHA256SUMS`

### Requirement: Reproducible build
Building the same tag with the Go toolchain named in `go.mod` SHALL produce byte-identical archives and `SHA256SUMS`, regardless of build machine, build time, file system timestamps or user.

#### Scenario: Two builds of one tag
- **WHEN** the release tool builds tag `v1.0.0` twice, on different machines or at different times
- **THEN** both `SHA256SUMS` files are byte-identical

### Requirement: Checksums
`SHA256SUMS` SHALL list the SHA-256 of every archive in the format `<hex>  <file name>`, one line per archive, sorted by file name, so that `sha256sum -c` and `shasum -a 256 -c` accept it.

#### Scenario: Checksum check
- **WHEN** a user runs `sha256sum -c SHA256SUMS` next to the downloaded archives
- **THEN** every archive reports `OK`

### Requirement: Build on GitHub without keys
Pushing a `v*` tag SHALL run the tests, build the release and create a draft GitHub release with the archives and `SHA256SUMS`. The workflow SHALL NOT hold, receive or use any signing key, and SHALL NOT publish the release.

#### Scenario: Tag pushed
- **WHEN** the maintainer pushes tag `v1.0.0`
- **THEN** a draft release `v1.0.0` with the four archives and `SHA256SUMS` exists and no signature is attached

#### Scenario: Tests fail
- **WHEN** `go vet` or `go test` fail for the tagged commit
- **THEN** no draft release is created

### Requirement: Local verification and signing
The maintainer's signing script SHALL rebuild the tag locally from a clean checkout, download the draft release, and sign only when the local and downloaded `SHA256SUMS` are byte-identical and every downloaded archive matches it. The signature SHALL be a detached, ASCII-armored OpenPGP signature `SHA256SUMS.asc` over `SHA256SUMS`, uploaded to the release, after which the script publishes the release.

#### Scenario: Builds match
- **WHEN** the maintainer runs the signing script for `v1.0.0` and the local build matches the draft
- **THEN** `SHA256SUMS.asc` is uploaded and the release is published

#### Scenario: Builds differ
- **WHEN** the local `SHA256SUMS` differs from the downloaded one, or a downloaded archive does not match its checksum
- **THEN** the script stops with an error, signs nothing and leaves the release as a draft

### Requirement: User verification documented
The README SHALL document how to verify a download: import the maintainer's public key, check its fingerprint, run `gpg --verify SHA256SUMS.asc SHA256SUMS`, then check the archive checksum.

#### Scenario: User follows the README
- **WHEN** a user follows the README verification steps for a published release
- **THEN** gpg reports a good signature from the documented fingerprint and the archive checksum matches
