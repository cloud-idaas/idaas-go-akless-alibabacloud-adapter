// Package ossv1 adapts IDaaS PAM credentials to the Alibaba Cloud OSS V1 SDK.
package ossv1

import (
	"context"

	"github.com/aliyun/aliyun-oss-go-sdk/oss"
	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/internal/credentialprovider"
	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/provider"
)

// Provider retrieves current STS credentials through its shared PAM source.
type Provider struct {
	source *provider.IDaaSPamAlibabaCloudCredentialsProvider
}

var _ oss.CredentialsProviderE = (*Provider)(nil)

// New uses the initialized Core factory and applies options to the PAM provider.
func New(roleArn string, options ...provider.CredentialsProviderOption) (*Provider, error) {
	source, err := provider.GetAlibabaCloudCredentialsProviderWithOptions(roleArn, options...)
	if err != nil {
		return nil, err
	}
	return FromProvider(source), nil
}

// FromProvider reuses the given PAM provider and its credential cache.
func FromProvider(source *provider.IDaaSPamAlibabaCloudCredentialsProvider) *Provider {
	return &Provider{source: source}
}

// Close releases the underlying PAM provider. Close a shared source after its last user.
func (p *Provider) Close() error { return p.source.Close() }

// GetCredentials 实现 oss.CredentialsProvider（best-effort：失败时返回空凭证）。
// 优先实现 GetCredentialsE 以返回错误。
//
// 注意：OSS V1 SDK 的部分调用点直接调用 GetCredentials() 而非 GetCredentialsE()，
// 该接口无 error 返回。失败时此处返回空凭证并记录告警日志，避免错误被静默吞掉后、
// 下游 OSS 请求用空凭证签名失败却难以排查根因。
func (p *Provider) GetCredentials() oss.Credentials {
	cred, err := p.GetCredentialsE()
	if err != nil {
		// OSS V1 GetCredentials 无 ctx 参数，日志用 context.Background()。
		// 复用底层 provider 经 WithLogger 注入的 logger（未注入时为核心 SDK
		// 默认的 logger.Default()），与 refreshCredential 降级告警走同一日志实例。
		credentialprovider.LoggerFor(p.source).Warn(context.Background(),
			"IDaaSPamOSSV1CredentialsProvider: get credentials failed; "+
				"returning empty credentials (OSS V1 GetCredentials has no error return)",
			"error", err)
		return &ossV1Credentials{}
	}
	return cred
}

// GetCredentialsE 实现 oss.CredentialsProviderE，返回错误。
func (p *Provider) GetCredentialsE() (oss.Credentials, error) {
	cred, err := p.source.GetStsCredential()
	if err != nil {
		return nil, err
	}
	return &ossV1Credentials{
		accessKeyId:     cred.AccessKeyId,
		accessKeySecret: cred.AccessKeySecret,
		securityToken:   cred.SecurityToken,
	}, nil
}

// ossV1Credentials 实现 oss.Credentials 接口。
type ossV1Credentials struct {
	accessKeyId     string
	accessKeySecret string
	securityToken   string
}

func (c *ossV1Credentials) GetAccessKeyID() string     { return c.accessKeyId }
func (c *ossV1Credentials) GetAccessKeySecret() string { return c.accessKeySecret }
func (c *ossV1Credentials) GetSecurityToken() string   { return c.securityToken }

func (ossV1Credentials) String() string     { return "ossV1Credentials{redacted}" }
func (c ossV1Credentials) GoString() string { return c.String() }
