// Package pam provides credentials-go, OSS and SLS credential adapters.
package pam

import (
	"context"

	"github.com/aliyun/credentials-go/credentials"
	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/domain"
	base "github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/provider"
	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
	coreprovider "github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

// IDaaSPamAlibabaCloudCredentialsProvider obtains and caches Alibaba Cloud STS credentials.
type IDaaSPamAlibabaCloudCredentialsProvider base.IDaaSPamAlibabaCloudCredentialsProvider

// CredentialsProviderOption configures a credential provider.
type CredentialsProviderOption func(*credentialsProviderConfig)

type credentialsProviderConfig struct {
	options []base.CredentialsProviderOption
}

func legacyOption(option base.CredentialsProviderOption) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.options = append(c.options, option)
	}
}

func providerOptions(options []CredentialsProviderOption) []base.CredentialsProviderOption {
	cfg := credentialsProviderConfig{options: make([]base.CredentialsProviderOption, 0, len(options))}
	for _, option := range options {
		option(&cfg)
	}
	return cfg.options
}

func (p *IDaaSPamAlibabaCloudCredentialsProvider) source() *base.IDaaSPamAlibabaCloudCredentialsProvider {
	return (*base.IDaaSPamAlibabaCloudCredentialsProvider)(p)
}

var _ credentials.Credential = (*IDaaSPamAlibabaCloudCredentialsProvider)(nil)

// NewIDaaSPamAlibabaCloudCredentialsProvider creates a provider using explicit options.
func NewIDaaSPamAlibabaCloudCredentialsProvider(opts ...CredentialsProviderOption) (*IDaaSPamAlibabaCloudCredentialsProvider, error) {
	p, err := base.NewIDaaSPamAlibabaCloudCredentialsProvider(providerOptions(opts)...)
	return (*IDaaSPamAlibabaCloudCredentialsProvider)(p), err
}

// GetAlibabaCloudCredentialsProvider creates a provider using the initialized Core factory.
func GetAlibabaCloudCredentialsProvider(roleArn string) (*IDaaSPamAlibabaCloudCredentialsProvider, error) {
	return GetAlibabaCloudCredentialsProviderWithOptions(roleArn)
}

// GetAlibabaCloudCredentialsProviderWithOptions applies options after the Core factory defaults.
func GetAlibabaCloudCredentialsProviderWithOptions(roleArn string, options ...CredentialsProviderOption) (*IDaaSPamAlibabaCloudCredentialsProvider, error) {
	p, err := base.GetAlibabaCloudCredentialsProviderWithOptions(roleArn, providerOptions(options)...)
	return (*IDaaSPamAlibabaCloudCredentialsProvider)(p), err
}

// WithRoleArn 设置云账号角色外部标识（roleArn）。
func WithRoleArn(roleArn string) CredentialsProviderOption {
	return legacyOption(base.WithRoleArn(roleArn))
}

// WithDeveloperApiEndpoint 设置 PAM Developer API 端点。
func WithDeveloperApiEndpoint(endpoint string) CredentialsProviderOption {
	return legacyOption(base.WithDeveloperApiEndpoint(endpoint))
}

// WithIdaasInstanceId 设置 IDaaS 实例 ID。
func WithIdaasInstanceId(instanceId string) CredentialsProviderOption {
	return legacyOption(base.WithIdaasInstanceId(instanceId))
}

// WithOidcTokenProvider 直接设置 OIDC Token 提供者（高级用法，常用于测试注入）。
func WithOidcTokenProvider(p coreprovider.OidcTokenProvider) CredentialsProviderOption {
	return legacyOption(base.WithOidcTokenProvider(p))
}

// WithCredentialProvider 设置核心 SDK 凭证提供者（IDaaSCredentialProvider）。
func WithCredentialProvider(p coreprovider.IDaaSCredentialProvider) CredentialsProviderOption {
	return legacyOption(base.WithCredentialProvider(p))
}

// WithDurationSeconds requests a PAM STS lifetime of 900 to 43200 seconds.
func WithDurationSeconds(seconds int) CredentialsProviderOption {
	return legacyOption(base.WithDurationSeconds(seconds))
}

// WithFailureMode selects STRICT to propagate refresh failures or LENIENT (the default) to reuse valid credentials.
func WithFailureMode(mode enums.FailureMode) CredentialsProviderOption {
	return legacyOption(base.WithFailureMode(mode))
}

// WithConnectTimeout 设置连接超时（毫秒）。
func WithConnectTimeout(timeout int) CredentialsProviderOption {
	return legacyOption(base.WithConnectTimeout(timeout))
}

// WithReadTimeout 设置读取超时（毫秒）。
func WithReadTimeout(timeout int) CredentialsProviderOption {
	return legacyOption(base.WithReadTimeout(timeout))
}

// WithUnsafeIgnoreSSLCert 默认校验 PAM 服务器证书，独立于 Core；显式开启时跳过校验，令牌与 STS 凭据可能被截获，仅限本地调试。
func WithUnsafeIgnoreSSLCert(ignore bool) CredentialsProviderOption {
	return legacyOption(base.WithUnsafeIgnoreSSLCert(ignore))
}

// WithUseEnvProxy 选择环境代理策略，同时清除之前设置或从 Core 继承的显式代理开关和地址。
// 如需显式代理优先，请在此选项之后设置 WithUseHttpsProxy 和 WithHttpsProxy。
func WithUseEnvProxy(enabled bool) CredentialsProviderOption {
	return legacyOption(base.WithUseEnvProxy(enabled))
}

// WithUseHttpsProxy enables or disables explicit HTTPS proxy routing for PAM HTTPS requests.
func WithUseHttpsProxy(enabled bool) CredentialsProviderOption {
	return legacyOption(base.WithUseHttpsProxy(enabled))
}

// WithHttpsProxy 指定 PAM 的 HTTP(S) 代理；非空地址启用代理，空地址选择直连。
// 支持代理认证，构造失败时隐藏代理地址。后设置的 WithUseEnvProxy 会切换回环境代理。
func WithHttpsProxy(proxyURL string) CredentialsProviderOption {
	return legacyOption(base.WithHttpsProxy(proxyURL))
}

// WithLogger 注入日志实现，接收核心 SDK 的 logger.Logger 接口。
func WithLogger(l logger.Logger) CredentialsProviderOption {
	return legacyOption(base.WithLogger(l))
}

// WithPreflight requests STS credentials during construction and returns any refresh error.
func WithPreflight() CredentialsProviderOption {
	return legacyOption(base.WithPreflight())
}

// WithUserAgentConfiguration configures only User-Agent diagnostic metadata.
func WithUserAgentConfiguration(h *config.HttpConfiguration) CredentialsProviderOption {
	return legacyOption(base.WithUserAgentConfiguration(h))
}

// GetCredential returns the current credentials-go model.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetCredential() (*credentials.CredentialModel, error) {
	return p.source().GetCredential()
}

// GetStsCredential returns the current STS credential.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetStsCredential() (*domain.AlibabaCloudStsCredential, error) {
	return p.source().GetStsCredential()
}

// GetStsCredentialWithContext returns the STS credential within the caller's wait deadline.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetStsCredentialWithContext(ctx context.Context) (*domain.AlibabaCloudStsCredential, error) {
	return p.source().GetStsCredentialWithContext(ctx)
}

// GetAccessKeyId returns the current access key ID.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetAccessKeyId() (*string, error) {
	return p.source().GetAccessKeyId()
}

// GetAccessKeySecret returns the current access key secret.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetAccessKeySecret() (*string, error) {
	return p.source().GetAccessKeySecret()
}

// GetSecurityToken returns the current STS token.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetSecurityToken() (*string, error) {
	return p.source().GetSecurityToken()
}

// GetBearerToken implements the credentials-go bearer-token accessor.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetBearerToken() *string {
	return p.source().GetBearerToken()
}

// GetType returns the credentials-go provider type.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetType() *string {
	return p.source().GetType()
}

// Close releases the provider's resources.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) Close() error {
	return p.source().Close()
}

// GetRoleArn returns the configured role ARN.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetRoleArn() string {
	return p.source().GetRoleArn()
}

// GetOIDCToken returns an empty string.
//
// Deprecated: Obtain an access token directly from the configured Core credential provider.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetOIDCToken() string {
	return p.source().GetOIDCToken()
}

// GetIdaasInstanceId returns the configured IDaaS instance ID.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetIdaasInstanceId() string {
	return p.source().GetIdaasInstanceId()
}

// GetDeveloperApiEndpoint returns the normalized PAM endpoint.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetDeveloperApiEndpoint() string {
	return p.source().GetDeveloperApiEndpoint()
}

// GetConnectTimeout returns the connection timeout in milliseconds.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetConnectTimeout() int {
	return p.source().GetConnectTimeout()
}

// GetReadTimeout returns the read timeout in milliseconds.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetReadTimeout() int {
	return p.source().GetReadTimeout()
}

// String redacts provider configuration in diagnostics.
func (p IDaaSPamAlibabaCloudCredentialsProvider) String() string { return p.source().String() }

// GoString redacts provider configuration in Go-syntax diagnostics.
func (p IDaaSPamAlibabaCloudCredentialsProvider) GoString() string { return p.String() }
