# Contributing to idaas-go-akless-alibabacloud-adapter

First of all — thank you for taking the time to contribute! 🎉

This project is the Go adapter in the IDaaS AKless family (sibling to the
Java/Python Alibaba Cloud adapters and the Go AWS adapter). It obtains Alibaba
Cloud STS temporary credentials via the IDaaS PAM Developer API so that
applications can call Alibaba Cloud services without long-lived access keys.

The following guidelines help keep the adapter consistent, secure, and
cross-language-aligned.

## Prerequisites

- **Go >= 1.22**, matching `go.mod`. CI builds and tests on Go 1.22.x
  as well as the development toolchain. Use a supported, patched Go release
  for production.
- Access to [`idaas-go-core-sdk`](https://github.com/cloud-idaas/idaas-go-core-sdk)
  (pinned via `go.mod`; `go mod tidy` will fetch it).
- Familiarity with the [Core SDK's](https://github.com/cloud-idaas/idaas-go-core-sdk)
  `logger` / `cache` / `errors` / `http` / `factory` packages — this adapter is a
  thin layer over them.

## Development workflow

```bash
# 1. Fork & clone, then from the repo root:
go mod tidy

# 2. Format + vet
gofmt -w .
go vet ./...

# 3. Run the unit tests with coverage (CI enforces >= 80%)
go test ./... -race -coverpkg=./... -coverprofile=coverage.out -covermode=atomic
go tool cover -func=coverage.out | tail -1

# 4. Build every example (each has its own build tag)
for ex in generic oss_v1 oss_v2 sls; do
  go build -tags="example_${ex}" -o /tmp/example_build_${ex} ./examples
done

# 5. Vulnerability scan (CI runs this too)
# Use the scanner toolchain and version from .github/workflows/ci.yml.
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
for ex in generic oss_v1 oss_v2 sls; do
  go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 -tags="example_${ex}" ./examples
done
```

### Integration tests (opt-in)

Run local integration regressions without cloud credentials:

```bash
go test -race -tags=integration -run '^TestIntegrationRegression_' ./pam
```

These tests use synthetic credentials and local services. CI runs them on both
the minimum and development Go versions.

Integration tests hit a real IDaaS PAM and live Alibaba Cloud endpoints. They
are skipped by default and only run when explicitly enabled:

```bash
IDAAS_INTEGRATION=on \
IDAAS_ROLE_ARN="acs:ram::<uid>:role/<name>" \
go test -tags=integration ./pam/ -run TestIntegration -v -timeout 10m
```

See [`pam/integration_test.go`](pam/integration_test.go) for the required config
files and environment variables. **Never commit real credentials** —
`cloud_idaas.json`, `*.local.json`, `client-config.json`, and `.env*` are
already git-ignored.

Setting `SLS_ENDPOINT` selects strict SLS validation: `ListProject` must succeed.
Without it, the default endpoint allows an authentication probe that may be
denied by RAM/STS policy. Missing-role checks require the expected business code;
network and server failures fail the test.

## Coding standards

- **Go floor.** Keep source and dependencies compatible with Go 1.22. Any
  increase requires an explicit compatibility decision and a CHANGELOG entry.
- **Compatibility.** Check PAM request paths, query parameters and response fields against
  the service contract. When changing SDK error codes, coordinate with the other language
  maintainers and document migration for callers. Run the [contract tests](constants/constants_test.go).
- **Logger.** Use the injected `p.logger` (or `logger.Default()` fallback), never
  `log/slog` or `fmt.Println` in production code. See `WithLogger`.
- **No secrets in errors/logs.** Report field names, HTTP status and protocol error
  codes only. Never include response bodies, server messages, invalid field
  values or arbitrary external error causes, even when truncated. Test logs omit credential values.
- **Functional options.** New configuration goes through a `With*` option on
  `NewIDaaSPamAlibabaCloudCredentialsProvider`, mirroring the Java `Builder` /
  Python keyword-argument style.
- **Compile-time interface assertions.** Every credential-provider interface is
  asserted with `var _ <iface> = (*T)(nil)` so upstream signature changes fail at
  build time, not at the call site.

## Pull requests

1. Branch from `main` (`feature/<topic>` or `fix/<topic>`).
2. Keep changes focused; one concern per PR.
3. Update `CHANGELOG.md` under `## [Unreleased]` (Keep a Changelog format).
4. Ensure CI is green: fmt, vet, govulncheck, build, examples (per-tag),
   tests with >= 80% coverage.
5. If you touch the wire contract or the refresh time-point model, update
   `README.md`, `README_zh.md`, and the in-code doc comments together.

## Releases

Publish the Core version required by `go.mod` and review its checksums. Run CI on the public commit intended for release. From its clean checkout, validate the approved canonical Go module tag and push only that annotated tag:

```sh
sh scripts/release-version.sh "$version"
git tag -a "$version" "$revision" -m "$version"
git push origin "refs/tags/$version"
```

Use `v0.x.y` or `v1.x.y`, optionally with a prerelease suffix such as `-beta.1`. Go rewrites tags containing `+build` metadata. The [release workflow](.github/workflows/release.yml) reruns CI, checks the exact version and the Go module checksum of the checked-out commit using a fresh consumer module and an empty download cache, builds the public packages and attaches one ZIP per example and platform to the GitHub Release. Each ZIP contains the tagged binary, project notices, and the licenses for the linked modules and Go runtime. A prerelease suffix marks the Release as a prerelease. Fix an already published version with a new tag.

## Security disclosures

**Do not open a public issue for security vulnerabilities.** See
[SECURITY.md](SECURITY.md) for the responsible-reporting process.

## Code of conduct

Participation in this project is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
Please be kind.
