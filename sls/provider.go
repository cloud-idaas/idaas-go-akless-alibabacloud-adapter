// Package sls adapts IDaaS PAM credentials to the Alibaba Cloud SLS SDK.
package sls

import (
	sls "github.com/aliyun/aliyun-log-go-sdk"
	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/provider"
)

// Provider retrieves current STS credentials through its shared PAM source.
type Provider struct {
	source *provider.IDaaSPamAlibabaCloudCredentialsProvider
}

var _ sls.CredentialsProvider = (*Provider)(nil)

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

// GetCredentials 实现 sls.CredentialsProvider。
func (p *Provider) GetCredentials() (sls.Credentials, error) {
	cred, err := p.source.GetStsCredential()
	if err != nil {
		return sls.Credentials{}, err
	}
	return sls.Credentials{
		AccessKeyID:     cred.AccessKeyId,
		AccessKeySecret: cred.AccessKeySecret,
		SecurityToken:   cred.SecurityToken,
	}, nil
}
