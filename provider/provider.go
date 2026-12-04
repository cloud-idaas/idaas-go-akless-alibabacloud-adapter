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
