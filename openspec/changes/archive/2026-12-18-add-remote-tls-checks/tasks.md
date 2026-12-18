# Tasks

## 1. Handshake layer

- [x] 1.1 Add `remoteHandshake`, `remoteRoots` and `remoteSkipVerify` to `remote.go`, with shared spacing; `remoteGet` honours the skip switch; verify with tests for spacing across handshake and GET, a closed port (error names host) and a self-signed server reached by `remoteGet` only while the switch is set

## 2. REMOTE-TLS

- [x] 2.1 Implement the certificate probe (001–004) and the skip switch; verify expired (001), host name mismatch (001), self-signed (001), missing intermediate (003), root sent (004), expiring in 10 days (002), valid chain (none)
- [x] 2.2 Implement protocol probes (005, 006) and suite probes (007–011) plus 012; verify a modern server (only 012), TLS 1.0 accepted (005), TLS 1.3 disabled (006), AES-256-only TLS 1.2 (007), static RSA (008), CBC (009), RC4 (010), 3DES (011); and a guard test that Go still negotiates TLS 1.0 and RC4 with a local server

## 3. Wiring and docs

- [x] 3.1 Set `checks.Remote` to `RemoteTLS, RemoteHTTP, RemoteMetadata`; README rules and the "not tested" note; verify with a `RunAll(Remote)` test against a self-signed fake IdP that yields REMOTE-TLS-001 and the HTTP findings without errors

## 4. Integration

- [x] 4.1 Run `go vet ./...`, `go test ./...` and cross-builds for linux, freebsd and windows; all pass

## Workflow follow-up

- After merge, archive the change with `openspec archive add-remote-tls-checks`.
