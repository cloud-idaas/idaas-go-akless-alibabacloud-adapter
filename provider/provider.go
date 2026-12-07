// Package provider provides Alibaba Cloud STS credentials for credentials-go clients.
package provider

import (
	base "github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/internal/credentialprovider"
	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
	coreprovider "github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

// IDaaSPamAlibabaCloudCredentialsProvider obtains and caches Alibaba Cloud STS credentials.
type IDaaSPamAlibabaCloudCredentialsProvider = base.IDaaSPamAlibabaCloudCredentialsProvider

// CredentialsProviderOption configures a credential provider.
type CredentialsProviderOption = base.CredentialsProviderOption

// NewIDaaSPamAlibabaCloudCredentialsProvider creates a provider using explicit options.
func NewIDaaSPamAlibabaCloudCredentialsProvider(opts ...CredentialsProviderOption) (*IDaaSPamAlibabaCloudCredentialsProvider, error) {
	return base.NewIDaaSPamAlibabaCloudCredentialsProvider(opts...)
}

// GetAlibabaCloudCredentialsProvider creates a provider using the initialized Core factory.
func GetAlibabaCloudCredentialsProvider(roleArn string) (*IDaaSPamAlibabaCloudCredentialsProvider, error) {
	return base.GetAlibabaCloudCredentialsProvider(roleArn)
}

// GetAlibabaCloudCredentialsProviderWithOptions applies options after the Core factory defaults.
func GetAlibabaCloudCredentialsProviderWithOptions(roleArn string, options ...CredentialsProviderOption) (*IDaaSPamAlibabaCloudCredentialsProvider, error) {
	return base.GetAlibabaCloudCredentialsProviderWithOptions(roleArn, options...)
}

// WithRoleArn 设置云账号角色外部标识（roleArn）。
func WithRoleArn(roleArn string) CredentialsProviderOption {
	return base.WithRoleArn(roleArn)
}

// WithDeveloperApiEndpoint 设置 PAM Developer API 端点。
func WithDeveloperApiEndpoint(endpoint string) CredentialsProviderOption {
	return base.WithDeveloperApiEndpoint(endpoint)
}

// WithIdaasInstanceId 设置 IDaaS 实例 ID。
func WithIdaasInstanceId(instanceId string) CredentialsProviderOption {
	return base.WithIdaasInstanceId(instanceId)
}

// WithOidcTokenProvider 直接设置 OIDC Token 提供者（高级用法，常用于测试注入）。
func WithOidcTokenProvider(p coreprovider.OidcTokenProvider) CredentialsProviderOption {
	return base.WithOidcTokenProvider(p)
}

// WithCredentialProvider 设置核心 SDK 凭证提供者（IDaaSCredentialProvider）。
func WithCredentialProvider(p coreprovider.IDaaSCredentialProvider) CredentialsProviderOption {
	return base.WithCredentialProvider(p)
}

// WithDurationSeconds requests a PAM STS lifetime of 900 to 43200 seconds.
func WithDurationSeconds(seconds int) CredentialsProviderOption {
	return base.WithDurationSeconds(seconds)
}

// WithFailureMode selects STRICT to propagate refresh failures or LENIENT (the default) to reuse valid credentials.
func WithFailureMode(mode enums.FailureMode) CredentialsProviderOption {
	return base.WithFailureMode(mode)
}

// WithConnectTimeout 设置连接超时（毫秒）。
func WithConnectTimeout(timeout int) CredentialsProviderOption {
	return base.WithConnectTimeout(timeout)
}

// WithReadTimeout 设置读取超时（毫秒）。
func WithReadTimeout(timeout int) CredentialsProviderOption {
	return base.WithReadTimeout(timeout)
}

// WithUnsafeIgnoreSSLCert 默认校验 PAM 服务器证书，独立于 Core；显式开启时跳过校验，令牌与 STS 凭据可能被截获，仅限本地调试。
func WithUnsafeIgnoreSSLCert(ignore bool) CredentialsProviderOption {
	return base.WithUnsafeIgnoreSSLCert(ignore)
}

// WithUseEnvProxy 选择环境代理策略，同时清除之前设置或从 Core 继承的显式代理开关和地址。
// 如需显式代理优先，请在此选项之后设置 WithUseHttpsProxy 和 WithHttpsProxy。
func WithUseEnvProxy(enabled bool) CredentialsProviderOption {
	return base.WithUseEnvProxy(enabled)
}

// WithUseHttpsProxy enables or disables explicit HTTPS proxy routing for PAM HTTPS requests.
func WithUseHttpsProxy(enabled bool) CredentialsProviderOption {
	return base.WithUseHttpsProxy(enabled)
}

// WithHttpsProxy 指定 PAM 的 HTTP(S) 代理；非空地址启用代理，空地址选择直连。
// 支持代理认证，构造失败时隐藏代理地址。后设置的 WithUseEnvProxy 会切换回环境代理。
func WithHttpsProxy(proxyURL string) CredentialsProviderOption {
	return base.WithHttpsProxy(proxyURL)
}

// WithLogger 注入日志实现，接收核心 SDK 的 logger.Logger 接口。
func WithLogger(l logger.Logger) CredentialsProviderOption {
	return base.WithLogger(l)
}

// WithPreflight requests STS credentials during construction and returns any refresh error.
func WithPreflight() CredentialsProviderOption {
	return base.WithPreflight()
}

// WithUserAgentConfiguration configures only User-Agent diagnostic metadata.
func WithUserAgentConfiguration(h *config.HttpConfiguration) CredentialsProviderOption {
	return base.WithUserAgentConfiguration(h)
}
