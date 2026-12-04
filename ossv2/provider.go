// Package ossv2 adapts IDaaS PAM credentials to the Alibaba Cloud OSS V2 SDK.
package ossv2

import (
	"context"

	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/credentials"
	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/provider"
)

// Provider retrieves current STS credentials through its shared PAM source.
type Provider struct {
	source *provider.IDaaSPamAlibabaCloudCredentialsProvider
}

var _ credentials.CredentialsProvider = (*Provider)(nil)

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

// GetCredentials 实现 credentials.CredentialsProvider。
//
// OSS V2 传入的 ctx 透传给底层 provider：ctx 取消 / 超时时立即结束对凭证刷新的等待
// （见 GetStsCredentialWithContext），不再阻塞 OSS 请求线程。
func (p *Provider) GetCredentials(ctx context.Context) (credentials.Credentials, error) {
	cred, err := p.source.GetStsCredentialWithContext(ctx)
	if err != nil {
		return credentials.Credentials{}, err
	}
	expiration := cred.Expiration
	return credentials.Credentials{
		AccessKeyID:     cred.AccessKeyId,
		AccessKeySecret: cred.AccessKeySecret,
		SecurityToken:   cred.SecurityToken,
		Expires:         &expiration,
	}, nil
}
