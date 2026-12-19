# Tasks

## 1. Version subcommand

- [x] 1.1 Add `version` and `--version` to `run()` in `cmd/shibbocheck/run.go` (build info, `(devel)` fallback) and list `version` in the usage text; verify with a test in `run_test.go` that both forms print `shibbocheck (devel)` and return 0
- [x] 1.2 Document `shibbocheck version` in README; verify `go vet ./...` and `go test ./...` pass

## 2. Release tool

- [x] 2.1 Create `tools/release/main.go` (standard library only): build the four targets with the fixed environment, read version and `vcs.time` from each binary, fail on a version that is not the tag, write the deterministic archives and `SHA256SUMS` into a new output directory; verify `go vet ./...` passes
- [x] 2.2 Add `tools/release/main_test.go`: packing the same input twice gives identical tar.gz and zip bytes, the archive layout and modes are as specified, `SHA256SUMS` is sorted and in `sha256sum` format, and a version mismatch is an error; verify `go test ./tools/release` passes
- [x] 2.3 Reproducibility check on a scratch tag in a local clone: run the tool twice (once with a different `TZ`, umask and file mtimes) and verify both `SHA256SUMS` are identical and `shibbocheck version` reports the tag; also verify that a dirty worktree fails

## 3. Workflow and signing script

- [x] 3.1 Add `.github/workflows/release.yml` (tag `v*`, pinned action SHAs as in `build.yml`, least-privilege permissions, vet/test, release tool, `gh release create --draft --verify-tag`); verify it with `actionlint` if available, otherwise by review against `build.yml`
- [x] 3.2 Add `scripts/sign-release.sh` as in design.md (signed tag, worktree rebuild with `GOTOOLCHAIN` from `go.mod`, download, `cmp` plus checksum check, gpg detached armored signature, upload, publish, cleanup trap); verify with `sh -n` and `shellcheck` if available
- [x] 3.3 README: section "Download and verify" (key import, fingerprint, `gpg --verify`, `sha256sum -c` / `shasum -a 256 -c`, macOS quarantine note) and section "Releasing" for maintainers (`git tag -s`, push, run the script); SECURITY.md: release key fingerprint; verify the commands in the README run as written against the local build from 2.3

## 4. End-to-end

- [x] 4.1 After merge (with the maintainer's OK): push a signed test tag `v0.1.0-rc.1`, verify the draft has four archives plus `SHA256SUMS` and the CI version check passed, run `scripts/sign-release.sh v0.1.0-rc.1`, verify the signature with the README steps, then delete the test release and tag

## Workflow follow-up

- Archive the change in a separate `chore/archive-add-signed-release` branch and PR after merge.
- Cut the first real release with `git tag -s v0.1.0`.
