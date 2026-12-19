# Changelog

## [Unreleased]

Target version **`v0.1.3-beta.0`**.

### Error handling and migration

- Preserve bounded PAM codes and request IDs, including `X-IDaaS-Request-Id`. POP HTTP 200 with `code=401` and no role credentials is a 401 failure. Use `Classify(err)` from the Core `errors` package for retry decisions. Keep `errors.As` for 4xx `ClientError` and 5xx `ServerError`. Avoid relying on the `PamApiError` fallback.
- Retry throttling only during a shared first acquisition or after hard expiry. HTTP 400 `Throttling.User` qualifies for short retries. `NoPermission.OIDCToken` does not.
- Allow up to three retries with a 2 s total sleep budget. The 3500 ms soft budget limits starting retries. In-flight requests can finish later. Avoid additional transport retries.
- Retain valid STS credentials on ordinary renewal failure. From `stale` onward only `LENIENT` allows fallback. A failed first acquisition has no local cooldown. Expiry clears local cooldown once and preserves applicable `Retry-After` limits up to 60 s. A failed rescue restarts at a 1 s base with up to 20% jitter. Expired credentials are never returned.

### User-Agent

- Standardize User-Agent with the initiating SDK first, independent package versions, runtime and OS details, and a 512-byte header budget.
- Use Core `v0.1.3-beta.0` for the shared User-Agent configuration and header format.
- Sanitize diagnostic labels and fall back safely for invalid overrides; keep shared Core token requests isolated from downstream components.

### Endpoint validation

Endpoints accept surrounding ASCII spaces. Control characters, including tabs and CRLF at either end, now cause a configuration error. Remove these characters from existing endpoint settings before upgrading.

### Added

- Use the `ossv1`, `ossv2` and `sls` packages for service-specific credentials without importing unrelated cloud SDKs.
- `WithUserAgentConfiguration(*config.HttpConfiguration)` configures adapter User-Agent metadata. Convenience constructors inherit the Core SDK settings.
- `WithFailureMode(enums.FailureModeStrict)` opts the STS cache into strict refresh failures; existing callers retain LENIENT fallback.
- `WithUnsafeIgnoreSSLCert(bool)`, `WithUseEnvProxy(bool)`, `WithUseHttpsProxy(bool)`, and `WithHttpsProxy(string)` options in `provider` and `pam`; convenience constructors inherit Core `HttpConfiguration` timeouts and frozen `factory.GetProxyConfig()` proxy settings.

### Changed

- `GetOIDCToken()` is deprecated and returns an empty string. Obtain tokens directly from the configured Core credential provider when needed.
- Use the `provider` package for generic credentials without compiling OSS or SLS. The `pam` constructors remain available.
- Set the SLS dependency baseline to `aliyun-log-go-sdk v0.1.69`, retaining Go 1.22 compatibility and the existing credentials-provider interface.
- PAM requests identify both the Core SDK and this adapter with their independent module versions.

### Fixed

- Handle an already-expired credential in a successful PAM response using `ExpiredPamCredential` (previously `CredentialExpired`).
- Validate the effective PAM endpoint after applying constructor options, including explicit options supplied to a Core-backed factory.
- Sanitize ECS integration-test failures and require the expected missing-role business error. Enforce successful SLS operations when an endpoint is explicitly configured; permission-denial probes remain limited to the default endpoint mode.
- Unify default and explicit LENIENT cache behavior. Preserve sanitized refresh errors when no valid cached credential is available, and consistently wrap caller cancellation/deadlines as `CacheError(ClientRequestCanceled)` with context sentinel identity.
- Correct configuration-file secret-variable instructions, Go/SLS version documentation, and date-parser comments.
- Omit PAM response bodies, server messages, invalid expiration values and arbitrary external causes from errors and logs. Preserve protocol error codes and context cancellation identity; use `PamApiError` only when no usable code is available.
- Use the earlier parent/token expiration for cache deadlines and reject invalid supplied expiration fields.
- Return independent STS snapshots to prevent callers from mutating cached credentials.
- Remove the transitive `klauspost/compress` dependency affected by GO-2026-6865 from the default module graph.
- Preserve sanitized, detached SDK error classifications (`ProxyError`, `ProxyConnectError`, `TlsHandshakeFailed`, `ConnectTimeOut`, `ReadTimeOut`, `ConnectionRefused`, `ConnectError`, `OAuth2Error` code/status/requestId) across `safeCredentialCause` without exposing raw transport messages or response bodies, retain expired-cache refresh failure causes from Core (`IDAAS_USE_HTTPS_PROXY` / `HTTPS_PROXY` alignment), and reject embedded control characters or `:0` ports in PAM endpoints.

## [0.1.0-beta.3] - 2026-10-27

### Added
- `WithLogger(logger.Logger)` connects refresh diagnostics to the host application's logger.
- `GetStsCredentialWithContext(ctx)` supports caller cancellation and deadlines while the shared refresh can continue in the background.

### Changed
- Require Go 1.22 and use `aliyun-log-go-sdk v0.1.75`.
- Upgrade Core from `v0.1.0-alpha.3` to `v0.1.0-beta.1`. Custom `OidcTokenProvider` and `IDaaSCredentialProvider` implementations must also implement their context-aware methods.
- Use Core's prefetch, stale and hard-expiration time points for caching. Refresh failures may fall back only to unexpired credentials.
- Preserve an explicit endpoint scheme and reverse-proxy path; default a missing scheme to HTTPS.
- `Close()` delegates to the cached supplier and remains idempotent.

### Fixed
- Reject already-expired PAM credentials and preserve the adapter's `CredentialExpired` error classification.
- Parse RFC3339 timestamps, including fractional seconds, and legacy space-separated dates.
- Omit credential response contents from parsing errors and clarify configuration and timeout documentation.

## [0.1.0-beta.2] - 2026-09-23

### Added
- Read `ALIBABA_CLOUD_ROLE_ARN` when the constructor does not receive a role ARN.
- Add `Close()`, optional construction-time credential validation via `WithPreflight()`, and compile-time cloud SDK interface checks.
- Compile each cloud SDK example with its own build tag in CI.

### Changed
- Use the package-level constructors `GetAlibabaCloudCredentialsProvider`, `GetOSSV1CredentialsProvider`, `GetOSSV2CredentialsProvider` and `GetSLSCredentialsProvider`. They replace the former `IDaaSPamAklessCredentialFactory` methods.
- Rename `IDaaSPamCredentialsProvider` to `IDaaSPamAlibabaCloudCredentialsProvider`, including its constructor.
- Return the credential type `oidc_role_arn` instead of `sts`.
- Reject empty OIDC tokens before calling PAM and report exhausted credentials with `CredentialExpired`.

### Fixed
- Fail example builds when compilation fails and keep expiration and cache descriptions aligned with the implementation.

## [0.1.0-beta] - 2026-09-18

### Added
- Initial Alibaba Cloud adapter with generic credentials-go, OSS V1, OSS V2 and SLS credential providers.
- PAM-backed STS caching, automatic refresh, typed errors, bilingual documentation and cloud SDK examples.
