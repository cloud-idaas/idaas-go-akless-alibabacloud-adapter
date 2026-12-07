package credentialprovider

import (
	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

// 默认超时（毫秒），与 idaas-go-akless-aws-adapter 保持一致。
const (
	defaultConnectTimeout = 5000
	defaultReadTimeout    = 10000
)

// CredentialsProviderOption 配置 IDaaSPamAlibabaCloudCredentialsProvider 的函数式选项。
type CredentialsProviderOption func(*credentialsProviderConfig)

// credentialsProviderConfig 是 functional option（CredentialsProviderOption）的内部配置载体。
type credentialsProviderConfig struct {
	durationSeconds        *int
	developerApiEndpoint   string
	idaasInstanceId        string
	requireHTTPS           bool
	credentialSourceSet    bool
	credentialProvider     provider.IDaaSCredentialProvider // spec F-AKLESS-CORE-02 的主参数
	oidcTokenProvider      provider.OidcTokenProvider       // 高级/测试注入；设置后优先于 credentialProvider
	roleArn                string
	connectTimeout         int
	readTimeout            int
	unsafeIgnoreSSLCert    bool
	useEnvProxy            *bool
	useHttpsProxy          *bool
	httpsProxy             *string
	httpClient             http.HttpClient // 未导出，仅用于测试注入 fake client
	logger                 logger.Logger   // 日志实现；未注入时构造器回退 logger.Default()
	preflight              bool            // 构造期预检：立即换取一次 STS 验证链路，失败 fail-fast
	userAgentConfiguration *config.HttpConfiguration
	failureMode            *enums.FailureMode
}

// WithFailureMode controls STS refresh failures in the waiting phase.
// STRICT returns the refresh error; LENIENT may return an unexpired cached credential.
// Defaults to LENIENT. Core Token settings are independent.
func WithFailureMode(mode enums.FailureMode) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.failureMode = &mode
	}
}

// WithCredentialProvider 设置核心 SDK 凭证提供者（IDaaSCredentialProvider）。
// 适配层内部通过 oidcTokenAdapter 从中提取 AccessToken 作为 PAM 的 Bearer Token。
func WithCredentialProvider(p provider.IDaaSCredentialProvider) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.credentialProvider = nonNilCredential(p)
		c.credentialSourceSet = true
	}
}

// WithOidcTokenProvider 直接设置 OIDC Token 提供者（高级用法，常用于测试注入）。
// 设置后优先于 WithCredentialProvider。
func WithOidcTokenProvider(p provider.OidcTokenProvider) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.oidcTokenProvider = nonNilCredential(p)
		c.credentialSourceSet = true
	}
}

// WithDeveloperApiEndpoint 设置 PAM Developer API 端点。
//
// 端点会去除首尾 ASCII 空格和路径尾部斜杠，并拒绝换行、制表符等控制字符。
// 已带 http:// 或 https:// 则保留该 scheme（不强制升级），
// 无协议前缀时默认补 https://。显式声明 http:// 的内网/开发环境不会被改写；
// 是否让 Bearer Token 走明文由调用方自负。path 部分保留（支持 PAM 部署在反向
// 代理子路径下）；query/fragment 不属于端点语义，会被丢弃。
func WithDeveloperApiEndpoint(endpoint string) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.developerApiEndpoint = endpoint
	}
}

// WithIdaasInstanceId 设置 IDaaS 实例 ID。
func WithIdaasInstanceId(instanceId string) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.idaasInstanceId = instanceId
	}
}

// WithRoleArn 设置云账号角色外部标识（roleArn）。
// 留空时构造器从环境变量 ALIBABA_CLOUD_ROLE_ARN 兜底（对齐 Java/Python）。
func WithRoleArn(roleArn string) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.roleArn = roleArn
	}
}

// WithDurationSeconds requests a PAM STS lifetime of 900 to 43200 seconds.
// Omit this option to use the service default.
func WithDurationSeconds(seconds int) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.durationSeconds = &seconds
	}
}

// WithConnectTimeout 设置连接超时（毫秒）。
func WithConnectTimeout(timeout int) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.connectTimeout = timeout
	}
}

// WithReadTimeout 设置读取超时（毫秒）。
func WithReadTimeout(timeout int) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.readTimeout = timeout
	}
}

// WithUnsafeIgnoreSSLCert 默认校验 PAM 服务器证书，独立于 Core；显式开启时跳过校验，令牌与 STS 凭据可能被截获，仅限本地调试。
func WithUnsafeIgnoreSSLCert(ignore bool) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.unsafeIgnoreSSLCert = ignore
	}
}

// WithUseEnvProxy 选择环境代理策略，同时清除之前设置或从 Core 继承的显式代理开关和地址。
// 如需显式代理优先，请在此选项之后设置 WithUseHttpsProxy 和 WithHttpsProxy。
func WithUseEnvProxy(enabled bool) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.useEnvProxy = &enabled
		c.useHttpsProxy = nil
		c.httpsProxy = nil
	}
}

// WithUseHttpsProxy enables or disables explicit HTTPS proxy routing for PAM HTTPS requests.
func WithUseHttpsProxy(enabled bool) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.useEnvProxy = nil
		c.useHttpsProxy = &enabled
	}
}

// WithHttpsProxy 指定 PAM 的 HTTP(S) 代理；非空地址启用代理，空地址选择直连。
// 支持代理认证，构造失败时隐藏代理地址。后设置的 WithUseEnvProxy 会切换回环境代理。
func WithHttpsProxy(proxyURL string) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		enabled := proxyURL != ""
		c.useEnvProxy = nil
		c.useHttpsProxy = &enabled
		c.httpsProxy = &proxyURL
	}
}

// withHttpClient 注入自定义 HTTP 客户端（未导出，仅用于测试）。
func withHttpClient(h http.HttpClient) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.httpClient = h
	}
}

// WithPreflight 启用构造期预检：NewIDaaSPamAlibabaCloudCredentialsProvider 在返回前会立即向 PAM
// 换取一次 STS 凭证，验证整条链路（核心 SDK → OIDC Token → PAM → STS）是否可用，
// 任何环节失败均以原始错误 fail-fast 返回，避免配置类错误（client_secret 不匹配、
// role 未授权、端点错误等）延迟到首次业务请求才暴露。
//
// 注意：启用后构造函数会执行一次网络调用，默认不启用（遵循"构造期不做网络 IO"原则）。
// 推荐在 OSS V1 场景下启用——OSS V1 SDK 的部分调用点（conn.go 的凭证获取路径）走无
// error 返回的 GetCredentials()，错误会被降级为空凭证 + 告警日志，预检可把这些错误前
// 移到初始化阶段。
func WithPreflight() CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.preflight = true
	}
}

// WithLogger 注入日志实现，接收核心 SDK 的 logger.Logger 接口。
//
// 未注入时构造器回退 logger.Default()（一次性的 stderr 提示），与核心 SDK
// factory.effectiveLogger() 的回退口径一致。生产环境应通过本选项或进程级
// logger.SetDefault 注入真实实现：否则刷新失败降级告警（refreshCredential defer）
// 与 OSS V1 GetCredentials 失败告警只会向 stderr 打一次后静默，PAM 中断将
// 退化为只能从下游业务 403 反推。传入 nil 等同于不调用（使用 Default）。
//
// 走核心 SDK logger 包而非 log/slog，与核心 SDK 的 logger 抽象保持一致（并非受工具链下限约束）。
func WithLogger(l logger.Logger) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		if l != nil {
			c.logger = l
		}
	}
}
