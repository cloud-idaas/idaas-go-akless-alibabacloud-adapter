# idaas-go-akless-alibabacloud-adapter

[![Go Version](https://img.shields.io/badge/go-1.22%2B-blue)](https://go.dev/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Development Status](https://img.shields.io/badge/status-Beta-orange)](https://github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter)

[简体中文](README_zh.md) | English

Go SDK for IDaaS (Identity as a Service) AKless Alibaba Cloud Adapter — Enables AK-free authentication for Alibaba Cloud services using IDaaS PAM (Privileged Access Management) to obtain Alibaba Cloud STS temporary credentials.

## How It Works

```
┌──────────┐    OIDC Token    ┌──────────────┐  Alibaba Cloud STS  ┌─────────────┐
│  IDaaS   │ ──────────────►  │  PAM          │ ─────────────────► │  Alibaba   │
│  Core    │                  │  Developer    │   (AccessKeyId,    │  Cloud     │
│  SDK     │                  │  API          │    AccessKeySecret,│  Service   │
└──────────┘                  └──────────────┘    SecurityToken)   └─────────────┘
```

1. The IDaaS Core SDK obtains an **OIDC Token** (AccessToken) via machine-to-machine authentication
2. This adapter sends the OIDC Token to the **PAM Developer API** to obtain Alibaba Cloud STS temporary credentials
3. The temporary credentials are used to authenticate with **Alibaba Cloud services** (OSS V1/V2, SLS, and any service consuming `credentials-go`)
4. A credential read can start background refresh after two thirds of the STS lifetime. From four fifths onward, a read waits for refresh.

## Features

- **AK-free Authentication**: Uses OIDC Token to obtain Alibaba Cloud STS temporary credentials via IDaaS PAM
- **Multi-SDK Compatible**: Adapts four credential-provider interfaces — `credentials-go` (generic), OSS V1 SDK, OSS V2 SDK, and SLS SDK
- **Structured Errors**: All errors are typed (`ClientError`/`ServerError`/`CredentialError`/`ConfigError`) with error codes, supporting `errors.As`
- **Strict 4xx/5xx Split**: 4xx → `ClientError`, 5xx → `ServerError`. PAM protocol codes matching the supported format pass through. Malformed nonempty codes fall back to the HTTP error status. Missing codes fall back to `PamApiError`. Response bodies, server messages and arbitrary external error causes are omitted.
- **Package-level Constructors & Options**: Idiomatic Go package-level `Get*` functions (single `roleArn` arg, the rest pulled from the initialized Core SDK singleton); functional-options constructor for advanced / multi-instance use
- **Customizable Timeouts**: Supports separate connect and read timeout configuration

## Requirements

- Go >= 1.22
- Dependencies:
  - github.com/cloud-idaas/idaas-go-core-sdk v0.1.3-beta.0
  - Credential caching relies on Core’s `CacheError.Is` to identify expired values with a refresh failure. Keep replacements and vendored copies consistent with the declared Core version.
  - github.com/aliyun/credentials-go (generic adapter)
  - github.com/aliyun/aliyun-oss-go-sdk (OSS V1 adapter)
  - github.com/aliyun/alibabacloud-oss-go-sdk-v2 (OSS V2 adapter)
  - github.com/aliyun/aliyun-log-go-sdk v0.1.69 (SLS adapter; Go 1.22-compatible baseline without the affected compress dependency)

For generic credentials, import `github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/provider`. Import `ossv1`, `ossv2` or `sls` to build just the selected service SDK. Existing `pam` constructors and their named Go types retain their original package path.

Custom OIDC providers must implement `GetOidcTokenWithContext(ctx) (string, error)` and custom Core credential providers must implement `GetCredentialWithContext(ctx) (credential.IDaaSCredential, error)`. Pass the context through to the token request so cancellation and deadlines take effect.

When a sanitized cause has neither a usable upstream code nor an HTTP error status, its fallback code depends on the source: `HttpRequestFailed`, `OAuth2Error`, `InvalidConfiguration`, `CacheRefreshFailed`, `CredentialRequestFailed`, `ServerError`, `ClientError`.

## Installation

Install the OSS V1 package for the quick start. For generic credentials, OSS V2 or SLS, replace `ossv1` with `provider`, `ossv2` or `sls` respectively.

```bash
go get github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/ossv1
```

## Prerequisites

Initialize the IDaaS Core factory before using a convenience constructor. With the explicit constructor, supply your own credential source, PAM endpoint, instance ID and role.

1. Add and configure `idaas-go-core-sdk`, refer to [idaas-go-core-sdk README](https://github.com/cloud-idaas/idaas-go-core-sdk/blob/main/README.md) for details.

2. In the configuration file, set the `scope` to the IDaaS PAM scope:

   ```json
   {
       "scope": "urn:cloud:idaas:pam|.all"
   }
   ```

3. Complete the IDaaS Core SDK initialization:

   ```go
   import (
       "github.com/cloud-idaas/idaas-go-core-sdk/factory"
   )

   if err := factory.Init(); err != nil {
       log.Fatalf("Failed to initialize IDaaS: %v", err)
   }
   ```

## Quick Start

### OSS V1 SDK

```go
package main

import (
    "log"

    "github.com/aliyun/aliyun-oss-go-sdk/oss"

    "github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/ossv1"
    "github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/provider"
    "github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

func main() {
    // 1. Initialize IDaaS Core SDK
    if err := factory.Init(); err != nil {
        log.Fatalf("Failed to initialize IDaaS: %v", err)
    }

    // 2. Create OSS V1 credentials provider
    credProvider, err := ossv1.New("acs:ram::<uid>:role/<name>", provider.WithDurationSeconds(1800))
    if err != nil {
        log.Fatalf("Failed to create provider: %v", err)
    }
    defer credProvider.Close()

    // 3. Create OSS client with akless credentials
    client, err := oss.New("https://oss-cn-hangzhou.aliyuncs.com", "", "",
        oss.AuthVersion(oss.AuthV4), oss.Region("cn-hangzhou"), oss.SetCredentialsProvider(credProvider))
    if err != nil {
        log.Fatalf("Failed to create OSS client: %v", err)
    }
    bucketClient, err := client.Bucket("your-bucket")
    if err != nil {
        log.Fatalf("Failed to select bucket: %v", err)
    }
    result, err := bucketClient.ListObjects(oss.MaxKeys(100))
    if err != nil {
        log.Fatalf("Failed to list objects: %v", err)
    }
    for _, obj := range result.Objects {
        log.Println(obj.Key)
    }
}
```

### Generic (`credentials-go`)

After initializing the Core factory, create the generic credentials provider.

```go
import "github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/provider"

func genericProvider(roleArn string) (*provider.IDaaSPamAlibabaCloudCredentialsProvider, error) {
    return provider.GetAlibabaCloudCredentialsProviderWithOptions(roleArn, provider.WithDurationSeconds(1800))
}
```

## API Reference

### Constructors

| Function | Return Type | Description |
|----------|-------------|-------------|
| `pam.GetAlibabaCloudCredentialsProvider(roleArn)` | `(*IDaaSPamAlibabaCloudCredentialsProvider, error)` | Generic `credentials-go` Credential |
| `pam.GetOSSV1CredentialsProvider(roleArn)` | `(*IDaaSPamOSSV1CredentialsProvider, error)` | OSS V1 SDK CredentialsProvider |
| `pam.GetOSSV2CredentialsProvider(roleArn)` | `(*IDaaSPamOSSV2CredentialsProvider, error)` | OSS V2 SDK CredentialsProvider |
| `pam.GetSLSCredentialsProvider(roleArn)` | `(*IDaaSPamSLSCredentialsProvider, error)` | SLS SDK CredentialsProvider |

These constructors inherit the initialized Core configuration (including `httpConfiguration` timeouts and the active resolved proxy settings from `useHttpsProxy`/`httpsProxy`, `useEnvProxy`, or `IDAAS_USE_HTTPS_PROXY`/`HTTPS_PROXY`). An empty `roleArn` uses `ALIBABA_CLOUD_ROLE_ARN`. Each has a `WithOptions(roleArn, options...)` variant for options such as `WithDurationSeconds`, `WithConnectTimeout`, `WithReadTimeout`, `WithUnsafeIgnoreSSLCert`, `WithUseEnvProxy`, `WithUseHttpsProxy`, and `WithHttpsProxy`.

The Core-backed factory requires HTTPS unless Core was initialized with `allowInsecureEndpoint` for development. To switch instances, supply a credential source for the target instance. Explicitly passing only a nil source is a configuration error.

### IDaaSPamAlibabaCloudCredentialsProvider

Use `pam.With…` options with the legacy constructors and `provider.With…` options with the service packages. To share an existing PAM cache with a service package, pass `(*provider.IDaaSPamAlibabaCloudCredentialsProvider)(p)` to its `FromProvider` constructor.

| Method | Return Type | Description |
|--------|-------------|-------------|
| `GetCredential()` | `(*credentials.CredentialModel, error)` | Implements `credentials.Credential`. Returns cached STS, auto-refreshes if expired |
| `GetStsCredential()` | `(*domain.AlibabaCloudStsCredential, error)` | Returns the raw STS credential |
| `GetStsCredentialWithContext(ctx)` | `(*domain.AlibabaCloudStsCredential, error)` | Same, but the caller `ctx` can cancel/deadline the wait; cancellation returns `CacheError(ClientRequestCanceled)` while the refresh continues in the background |
| `GetRoleArn()` | `string` | Returns the cloud-account-role external id |
| `GetOIDCToken()` | `string` | Deprecated; returns an empty string. To obtain a token for an operation, call the Core provider’s `GetCredentialWithContext(ctx)`, check the error, then call `GetAccessToken()` on the returned credential. |
| `GetIdaasInstanceId()` | `string` | Returns the IDaaS instance ID |
| `GetDeveloperApiEndpoint()` | `string` | Returns the normalized PAM Developer API endpoint |
| `GetConnectTimeout()` | `int` | Returns the connect timeout (ms) |
| `GetReadTimeout()` | `int` | Returns the read timeout (ms) |
| `Close()` | `error` | Releases idle HTTP connections and cache resources. Safe to call repeatedly. |

### Constructor (Advanced)

```go
provider, err := pam.NewIDaaSPamAlibabaCloudCredentialsProvider(
    pam.WithCredentialProvider(credProvider),         // core SDK IDaaSCredentialProvider
    pam.WithDeveloperApiEndpoint("https://pam.example.com"),
    pam.WithIdaasInstanceId("your-instance-id"),
    pam.WithRoleArn("acs:ram::<uid>:role/<name>"),
    // pam.WithDurationSeconds(3600), // Optional, 900 to 43200 seconds. Omit to use the service default.
    pam.WithOidcTokenProvider(oidcProvider),  // optional, direct OIDC source (takes precedence over WithCredentialProvider)
    pam.WithConnectTimeout(5000),  // optional, default 5000ms
    pam.WithReadTimeout(10000),    // optional, default 10000ms
    pam.WithUnsafeIgnoreSSLCert(false), // optional, default false
    pam.WithUseEnvProxy(false),         // optional, overrides IDAAS_USE_HTTPS_PROXY fallback when explicit proxy URL is unset
    pam.WithUseHttpsProxy(false),       // optional, enables or disables explicit proxy settings
    // pam.WithHttpsProxy("http://proxy.example.com:3128"),
    pam.WithPreflight(),           // optional, construction-time STS exchange to fail-fast validate the chain
    pam.WithLogger(l),             // optional, logger.Logger injection; defaults to logger.Default()
    pam.WithFailureMode(enums.FailureModeStrict), // optional; enums is from the Core SDK
)
```

### Operational Notes

Never log a formatted or serialized cloud SDK credential object.

- **Multi-instance**: The package-level constructors (`GetAlibabaCloudCredentialsProvider`, etc.) read from the Core SDK process-wide singleton (initialized via `factory.Init` / `factory.InitWithConfig`), which holds a single IDaaS instance config. To use multiple IDaaS instances/roles in one process, construct each provider with the full-arg `NewIDaaSPamAlibabaCloudCredentialsProvider(With*...)`.
- A shared refresh obtains an OIDC token and then calls PAM. Use `GetStsCredentialWithContext(ctx)` to bound how long the caller waits.
- **Clock skew**: The 1/5 stale-degrade buffer also absorbs modest clock skew between the client and PAM. Large skew may shift the refresh point; keep NTP healthy.
- **Failure semantics**: Default and explicit `LENIENT` use the same policy and permit fallback only to a still-valid cached credential after a refresh failure. `WithFailureMode(enums.FailureModeStrict)` propagates failures in the waiting phase. Without valid cached credentials, refresh errors retain their sanitized types and PAM error codes. `ExpiredPamCredential` identifies an already-expired PAM response; `CredentialExpired` indicates expiration before delivery. Core Token failure-mode settings do not configure the STS cache. Refresh diagnostics use the injected logger.
- **Expiration and snapshots**: The parent `accessCredentialExpiresAt` (Unix seconds) and STS `expiration` are validated when present; the earlier deadline governs refresh and hard expiry. Invalid supplied fields are rejected. `GetStsCredential` returns an independent snapshot that callers may modify without changing the cache.

## Upgrading to `v0.1.3-beta.0` and handling STS retries

Import `github.com/cloud-idaas/idaas-go-core-sdk/errors` as `coreerrors`. Replace checks for fallback strings such as `PamApiError` with `Kind`, `StatusCode`, `ErrorCode` and `RequestId` from `coreerrors.Classify(err)`. PAM preserves bounded service codes and checks the body for a request ID before headers such as `X-IDaaS-Request-Id`. Standard `errors.As` still matches `ClientError` for 4xx and `ServerError` for 5xx. POP HTTP 200 with `code=401` and no role credentials is a 401 failure.

HTTP 400 `Throttling.User` permits short STS retries. `NoPermission.OIDCToken` indicates a rejected token and requires checking the OIDC assertion. Use `coreerrors.IsThrottling(err)` to identify throttling. `coreerrors.IsRetryable(err)` also includes transient failures.

- **First acquisition or hard expiry.** Only throttling triggers short retries. Callers share one refresh with up to three retries. Equal Jitter waits are 150–300, 300–600 and 550–1100 ms. A valid `Retry-After` takes precedence if longer. The 2-second budget limits scheduled backoffs. A late wake-up counts against future waits. The scheduled retry still runs if the 3500 ms budget and caller deadline allow it.
- **Timeouts.** A 3500 ms soft budget counts network time and actual sleep from the first request. The provider skips a wait that would use up this budget and checks again before sending a retry. In-flight requests keep their original timeouts and can still succeed beyond the budget. One caller timing out does not cancel shared work. Disable additional retries in custom HTTP clients.
- **Renewal.** An ordinary failure ends the round immediately and preserves the valid credential. Both modes can serve it after failed prefetch. From `stale` onward, only `LENIENT` may fall back after failure or during cooldown. `STRICT` returns an error. Neither mode returns expired credentials.
- **Cooldown.** No request starts during cooldown. A cache that has never held credentials has no local delay. Renewal and rescue failures use 1, 2, 4, 8, then 10 s plus 0–20% jitter. Hard expiry resets the local delay and count once. A valid `Retry-After` on throttling or HTTP 503/429 still applies for up to 60 s. Once allowed, the first caller starts a rescue refresh. Failure restarts cooldown at a 1 s base. Success clears it.

## User-Agent

Requests made by this adapter to IDaaS PAM start with `idaas-go-akless-alibabacloud-adapter/<adapter-version> idaas-go-core-sdk/<core-version> Go/<go-version> OS(<goos>; <goarch>)`. Each version comes from its own module build metadata, or an explicit `-ldflags -X` stamp; local source replacements use `unknown`.

The convenience factory inherits Core's hostname switch/alias, application name/version, and deployment label. Advanced constructors accept `WithUserAgentConfiguration(*config.HttpConfiguration)` from the Core config package; this option affects only User-Agent metadata. The header is sanitized and built during construction within a 512-byte budget.

These are direct PAM REST calls, so they do not add an unused `idaas-go-pam-client-sdk` identifier. Core's own Token requests retain the Core identifier; cloud service SDKs continue to control their own request headers.

## Environment Variables

| Variable | Description |
|----------|-------------|
| `CLOUD_IDAAS_CONFIG_PATH` | Path to the IDaaS configuration file. Defaults to `~/.cloud_idaas/client-config.json` |
| `CLOUD_IDAAS_CLIENT_SECRET` | Used by Core’s explicit `LoadFromEnv()` configuration loader. File-based configuration must set `authnConfiguration.clientSecretEnvVarName`; `samples/cloud_idaas.json` names `IDAAS_CLIENT_SECRET` |
| `ALIBABA_CLOUD_ROLE_ARN` | Cloud-account-role ARN (`acs:ram::<uid>:role/<name>`). Used as a fallback when `roleArn` is not passed to a constructor — aligned with the Java/Python adapters' `roleArn` env-var fallback |

## Support and Feedback

- **Issues & Feedback**: [Submit an Issue](https://github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/issues)
- **Security Disclosures**: See [Security Policy](SECURITY.md) for responsible-reporting guidelines.

## License

This project is licensed under the [Apache License 2.0](LICENSE).
