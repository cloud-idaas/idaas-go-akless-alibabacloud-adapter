# idaas-go-akless-alibabacloud-adapter

[![Go Version](https://img.shields.io/badge/go-1.22%2B-blue)](https://go.dev/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Development Status](https://img.shields.io/badge/status-Beta-orange)](https://github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter)

[English](README.md) | 简体中文

IDaaS（身份即服务）Akless 阿里云适配器 Go SDK —— 通过 IDaaS PAM（特权访问管理）获取阿里云 STS 临时凭证，实现应用无 AK 接入阿里云服务。

## 工作原理

```
┌──────────┐    OIDC Token    ┌──────────────┐  阿里云 STS 凭证  ┌─────────────┐
│  IDaaS   │ ──────────────►  │  PAM          │ ─────────────────► │  阿里云    │
│  Core    │                  │  Developer    │   (AccessKeyId,    │  云服务    │
│  SDK     │                  │  API          │    AccessKeySecret,│ (OSS/SLS等)│
└──────────┘                  └──────────────┘    SecurityToken) └─────────────┘
```

1. IDaaS Core SDK 通过机器到机器认证获取 **OIDC Token**（AccessToken）
2. 本适配器用 OIDC Token 调用 **PAM Developer API** 获取阿里云 STS 临时凭证
3. 临时凭证用于访问**阿里云服务**（OSS V1/V2、SLS 及任何消费 `credentials-go` 的服务）
4. 读取凭据时检查刷新窗口。STS 有效期达到 2/3 后可触发后台预取，达到 4/5 后读取会等待刷新。

## 功能特性

- **无 AK 认证**：用 OIDC Token 经 IDaaS PAM 换取阿里云 STS 临时凭证
- **多 SDK 适配**：适配四套凭证接口 —— `credentials-go`（通用）、OSS V1 SDK、OSS V2 SDK、SLS SDK
- **结构化错误**：全部错误有类型（`ClientError`/`ServerError`/`CredentialError`/`ConfigError`）带错误码，支持 `errors.As`
- **4xx/5xx 严格分流**：4xx → `ClientError`，5xx → `ServerError`。透传格式合法的 PAM 协议码，格式非法的非空码回退为 HTTP 错误状态码，缺少码时使用 `PamApiError`；不输出响应体、服务端消息及任意外部错误原因。
- **包级构造函数与选项**：Go 惯用包级 `Get*` 函数（单参 `roleArn`，其余从已初始化的核心 SDK 单例取）；高级/多实例用法用 functional-options 构造器
- **可定制超时**：连接超时与读取超时分别配置

## 环境要求

- Go >= 1.22
- 依赖：
  - github.com/cloud-idaas/idaas-go-core-sdk v0.1.3-beta.0
  - 凭据缓存通过 Core 的 `CacheError.Is` 识别带刷新失败原因的过期错误。覆盖依赖或更新 vendor 时，请保持与所声明 Core 版本一致。
  - github.com/aliyun/credentials-go（通用适配器）
  - github.com/aliyun/aliyun-oss-go-sdk（OSS V1 适配器）
  - github.com/aliyun/alibabacloud-oss-go-sdk-v2（OSS V2 适配器）
  - github.com/aliyun/aliyun-log-go-sdk v0.1.69（SLS 适配器；兼容 Go 1.22，默认依赖图不引入受影响的 compress）

通用凭证可单独导入 `github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/provider`。OSS V1、OSS V2、SLS 分别导入 `ossv1`、`ossv2`、`sls`，只编译所用服务的 SDK。旧 `pam` 构造器及具名类型保留原包路径。

自定义 OIDC 提供者需实现 `GetOidcTokenWithContext(ctx) (string, error)`，自定义 Core 凭据提供者需实现 `GetCredentialWithContext(ctx) (credential.IDaaSCredential, error)`。将 ctx 传给底层取票请求，使取消和截止时间生效。

传输异常经过脱敏后，如果无法保留上游错误码或有效 HTTP 错误状态码，将按来源使用以下兜底码：`HttpRequestFailed`, `OAuth2Error`, `InvalidConfiguration`, `CacheRefreshFailed`, `CredentialRequestFailed`, `ServerError`, `ClientError`。

## 安装

以下命令安装快速开始所用的 OSS V1 入口。只使用通用凭据、OSS V2 或 SLS 时，将末尾的 `ossv1` 分别替换为 `provider`、`ossv2` 或 `sls`。

```bash
go get github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/ossv1
```

## 前置准备

使用便捷工厂前需初始化 IDaaS Core。使用显式构造器时，可直接传入凭据源、PAM 端点、实例 ID 和角色。

1. 添加并配置 `idaas-go-core-sdk`，详见 [idaas-go-core-sdk README](https://github.com/cloud-idaas/idaas-go-core-sdk/blob/main/README_zh.md)。

2. 配置文件中设置 PAM `scope`：

   ```json
   {
       "scope": "urn:cloud:idaas:pam|.all"
   }
   ```

3. 完成 IDaaS Core SDK 初始化：

   ```go
   import (
       "github.com/cloud-idaas/idaas-go-core-sdk/factory"
   )

   if err := factory.Init(); err != nil {
       log.Fatalf("初始化 IDaaS 失败: %v", err)
   }
   ```

## 快速开始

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
    // 1. 初始化 IDaaS Core SDK
    if err := factory.Init(); err != nil {
        log.Fatalf("初始化 IDaaS 失败: %v", err)
    }

    // 2. 创建 OSS V1 凭证提供者
    credProvider, err := ossv1.New("acs:ram::<uid>:role/<name>", provider.WithDurationSeconds(1800))
    if err != nil {
        log.Fatalf("创建 provider 失败: %v", err)
    }
    defer credProvider.Close()

    // 3. 用 akless 凭证创建 OSS 客户端
    client, err := oss.New("https://oss-cn-hangzhou.aliyuncs.com", "", "",
        oss.AuthVersion(oss.AuthV4), oss.Region("cn-hangzhou"), oss.SetCredentialsProvider(credProvider))
    if err != nil {
        log.Fatalf("创建 OSS 客户端失败: %v", err)
    }
    bucketClient, err := client.Bucket("your-bucket")
    if err != nil {
        log.Fatalf("选择 bucket 失败: %v", err)
    }
    result, err := bucketClient.ListObjects(oss.MaxKeys(100))
    if err != nil {
        log.Fatalf("列举对象失败: %v", err)
    }
    for _, obj := range result.Objects {
        log.Println(obj.Key)
    }
}
```

### 通用（`credentials-go`）

初始化 Core 工厂后，使用以下入口创建通用凭证提供者。

```go
import "github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/provider"

func genericProvider(roleArn string) (*provider.IDaaSPamAlibabaCloudCredentialsProvider, error) {
    return provider.GetAlibabaCloudCredentialsProviderWithOptions(roleArn, provider.WithDurationSeconds(1800))
}
```

## API 参考

### 构造函数

| 函数 | 返回类型 | 说明 |
|------|----------|------|
| `pam.GetAlibabaCloudCredentialsProvider(roleArn)` | `(*IDaaSPamAlibabaCloudCredentialsProvider, error)` | 通用 `credentials-go` Credential |
| `pam.GetOSSV1CredentialsProvider(roleArn)` | `(*IDaaSPamOSSV1CredentialsProvider, error)` | OSS V1 SDK CredentialsProvider |
| `pam.GetOSSV2CredentialsProvider(roleArn)` | `(*IDaaSPamOSSV2CredentialsProvider, error)` | OSS V2 SDK CredentialsProvider |
| `pam.GetSLSCredentialsProvider(roleArn)` | `(*IDaaSPamSLSCredentialsProvider, error)` | SLS SDK CredentialsProvider |

便捷工厂继承已初始化的 Core 配置（含 `httpConfiguration` 超时以及当前生效的代理配置：`useHttpsProxy`/`httpsProxy`、`useEnvProxy` 或环境变量 `IDAAS_USE_HTTPS_PROXY`/`HTTPS_PROXY` 快照）。`roleArn` 留空时使用 `ALIBABA_CLOUD_ROLE_ARN`。以上工厂均提供 `WithOptions(roleArn, options...)` 版本，支持 `WithDurationSeconds`、`WithConnectTimeout`、`WithReadTimeout`、`WithUnsafeIgnoreSSLCert`、`WithUseEnvProxy`、`WithUseHttpsProxy`、`WithHttpsProxy` 等选项。

便捷工厂默认要求 HTTPS；开发环境使用 HTTP 须在初始化 Core 时显式启用 `allowInsecureEndpoint`。切换实例时需提供该实例的凭据源。只显式传入 nil 凭据源会返回配置错误。

### IDaaSPamAlibabaCloudCredentialsProvider

旧构造器使用 `pam.With…`，服务包使用 `provider.With…`。要与服务包共用已有 PAM 缓存，可将 `(*provider.IDaaSPamAlibabaCloudCredentialsProvider)(p)` 传入该服务包的 `FromProvider`。

| 方法 | 返回类型 | 说明 |
|------|----------|------|
| `GetCredential()` | `(*credentials.CredentialModel, error)` | 实现 `credentials.Credential`，返回缓存 STS，过期自动刷新 |
| `GetStsCredential()` | `(*domain.AlibabaCloudStsCredential, error)` | 返回原始 STS 凭证 |
| `GetStsCredentialWithContext(ctx)` | `(*domain.AlibabaCloudStsCredential, error)` | 同上；调用方 ctx 可取消/限时对刷新的等待，取消时返回 `CacheError(ClientRequestCanceled)`，刷新在后台继续并写入缓存 |
| `GetRoleArn()` | `string` | 云账号角色外部标识 |
| `GetOIDCToken()` | `string` | 已废弃，返回空字符串。操作确需令牌时，调用 Core 凭据源的 `GetCredentialWithContext(ctx)`，检查错误后，从返回的凭据调用 `GetAccessToken()`。 |
| `GetIdaasInstanceId()` | `string` | IDaaS 实例 ID |
| `GetDeveloperApiEndpoint()` | `string` | 规范化后的 PAM Developer API 端点 |
| `GetConnectTimeout()` | `int` | 连接超时（毫秒） |
| `GetReadTimeout()` | `int` | 读取超时（毫秒） |
| `Close()` | `error` | 释放空闲 HTTP 连接和缓存资源，可重复调用。 |

### 构造函数（高级用法）

```go
provider, err := pam.NewIDaaSPamAlibabaCloudCredentialsProvider(
    pam.WithCredentialProvider(credProvider),         // 核心 SDK IDaaSCredentialProvider
    pam.WithDeveloperApiEndpoint("https://pam.example.com"),
    pam.WithIdaasInstanceId("your-instance-id"),
    pam.WithRoleArn("acs:ram::<uid>:role/<name>"),
    // pam.WithDurationSeconds(3600), // 可选，900 至 43200 秒。省略时使用服务端默认值。
    pam.WithOidcTokenProvider(oidcProvider),  // 可选，直接注入 OIDC Token 来源（优先于 WithCredentialProvider）
    pam.WithConnectTimeout(5000),  // 可选，默认 5000ms
    pam.WithReadTimeout(10000),    // 可选，默认 10000ms
    pam.WithUnsafeIgnoreSSLCert(false), // 可选，默认 false
    pam.WithUseEnvProxy(false),         // 可选，未配置显式文件代理时覆盖环境变量 IDAAS_USE_HTTPS_PROXY 开关
    pam.WithUseHttpsProxy(false),       // 可选，显式启用或禁用代理
    // pam.WithHttpsProxy("http://proxy.example.com:3128"),
    pam.WithPreflight(),           // 可选，构造期立即换取一次 STS，fail-fast 验证整链路
    pam.WithLogger(l),             // 可选，注入 logger.Logger；未注入回退 logger.Default()
    pam.WithFailureMode(enums.FailureModeStrict), // 可选，enums 来自 Core SDK
)
```

### 运维须知

请勿将云 SDK 原生凭据对象整体格式化或序列化到日志中。

- **多实例**：包级构造函数（`GetAlibabaCloudCredentialsProvider` 等）从核心 SDK 进程级单例（经 `factory.Init` / `factory.InitWithConfig` 初始化）读取，只持有一份 IDaaS 实例配置。单进程内要用多个 IDaaS 实例/角色时，用全参 `NewIDaaSPamAlibabaCloudCredentialsProvider(With*...)` 分别构造。
- 一次共享刷新先取 OIDC 令牌，再调用 PAM。使用 `GetStsCredentialWithContext(ctx)` 可限制当前调用方的等待时间。
- **时钟漂移**：1/5 降级缓冲兼吸收客户端与 PAM 间的适度时钟漂移；漂移过大会偏移刷新点，请保持 NTP 正常。
- **失败语义**：默认与显式 `LENIENT` 使用同一策略，刷新失败时仅允许回退到仍有效的缓存；`WithFailureMode(enums.FailureModeStrict)` 在等待刷新阶段传播失败。无有效缓存时，保留刷新错误的脱敏类型及 PAM 业务错误码；PAM 返回已过期凭据时错误码为 `ExpiredPamCredential`，凭据在交付前过期时为 `CredentialExpired`。Core Token 的失败模式不配置 STS 缓存。刷新诊断通过注入的 logger 输出。
- **到期时间与快照**：父级 `accessCredentialExpiresAt`（Unix 秒）和 STS `expiration` 存在时均需合法，以较早期限计算刷新及硬过期；任一已提供字段非法则拒绝响应。`GetStsCredential` 返回独立快照，调用方修改不会污染缓存。

## `v0.1.3-beta.0` 升级说明与 STS 重试

将 `github.com/cloud-idaas/idaas-go-core-sdk/errors` 导入为 `coreerrors`。请将依赖 `PamApiError` 等兜底码的分支改为检查 `coreerrors.Classify(err)` 的 `Kind`、`StatusCode`、`ErrorCode` 和 `RequestId`。PAM 保留格式合法的服务端错误码，优先从响应体提取请求 ID，再查 `X-IDaaS-Request-Id` 等响应头。仍可用标准库 `errors.As` 匹配 4xx 的 `ClientError` 和 5xx 的 `ServerError`。POP 返回 HTTP 200、`code=401` 且缺少角色凭据时按 401 处理。

HTTP 400 `Throttling.User` 允许 STS 短重试。`NoPermission.OIDCToken` 表示令牌被拒，请检查 OIDC 断言。可用 `coreerrors.IsThrottling(err)` 区分限流。`coreerrors.IsRetryable(err)` 也包含瞬态错误。

- **冷启动或硬过期**时，只有限流才触发短重试。并发调用共享一轮刷新，首次请求后最多重试 3 次。Equal Jitter 等待依次为 150–300、300–600、550–1100 毫秒，与有效 `Retry-After` 取较大值。2 秒预算限制可安排的退避。延迟唤醒会消耗后续等待额度，已安排的重试仍可在 3500 毫秒软预算和调用期限内发起。
- **超时预算**从首次请求起计入网络耗时和实际睡眠。若计划等待将使总耗时达到 3500 毫秒软预算，则不再睡眠。发请求前再检查一次，预算耗尽即停止重试。在途请求仍受原有超时约束，跨过预算后返回的有效结果仍可写入。单个调用方等待超时不取消共享刷新。自定义 HTTP 客户端请勿叠加自动重试。
- **有效期内**续期失败保留有效凭据，本轮不等待重试。预取失败时两种模式均可继续使用有效值。进入 `stale` 后，刷新失败或仍在冷却时仅 `LENIENT` 可回退，`STRICT` 返回错误。两种模式均不交付过期值。
- **冷却期间**不发请求。从未成功缓存时没有本地冷却。续期或抢救失败时，本地冷却基准依次为 1、2、4、8、10 秒，叠加 0–20% 正抖动。首次硬过期只重置一次本地冷却和计数，限流或 HTTP 503/429 的有效 `Retry-After` 仍生效，最长 60 秒。服务端允许后，首个请求发起抢救，失败后从 1 秒基准重新冷却，成功写入后重置。

## User-Agent

适配器向 IDaaS PAM 发出的请求以 `idaas-go-akless-alibabacloud-adapter/<适配器自身版本> idaas-go-core-sdk/<Core版本> Go/<Go版本> OS(<系统>; <架构>)` 开头。各组件独立读取模块构建版本或显式 `-ldflags -X` 注入值；本地源码替换显示 `unknown`。

便捷工厂继承 Core 的 hostname 开关／别名、应用名／版本和部署标签。高级构造器可传入 `WithUserAgentConfiguration(*config.HttpConfiguration)`，类型来自 Core 的 config 包；该选项仅设置 User-Agent 元数据，请求头在构造时按 512 字节预算清洗并生成。

适配器直接调用 PAM REST，不添加未使用的 `idaas-go-pam-client-sdk` 标识。Core 取票请求保留 Core 标识，云服务 SDK 的业务请求头仍由对应官方 SDK 管理。

## 环境变量

| 变量 | 说明 |
|------|------|
| `CLOUD_IDAAS_CONFIG_PATH` | IDaaS 配置文件路径，默认为 `~/.cloud_idaas/client-config.json` |
| `CLOUD_IDAAS_CLIENT_SECRET` | Core 显式调用 `LoadFromEnv()` 时使用的变量名。文件配置须设置 `authnConfiguration.clientSecretEnvVarName`；`samples/cloud_idaas.json` 指定的是 `IDAAS_CLIENT_SECRET` |
| `ALIBABA_CLOUD_ROLE_ARN` | 云账号角色 ARN（`acs:ram::<uid>:role/<name>`）。未向构造器传入 `roleArn` 时作为兜底——与 Java/Python 适配层的 roleArn 环境变量回退对齐 |

## 支持与反馈

- **Issues 与反馈**：[提交 Issue](https://github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/issues)
- **安全漏洞披露**：见 [安全策略](SECURITY.md)，按负责任披露流程报告。

## 许可证

本项目基于 [Apache License 2.0](LICENSE) 授权。
