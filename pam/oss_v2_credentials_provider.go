package pam

import "github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/ossv2"

type ossv2Provider = ossv2.Provider

// IDaaSPamOSSV2CredentialsProvider adapts PAM credentials to the OSSV2 SDK.
type IDaaSPamOSSV2CredentialsProvider struct {
	*ossv2Provider
}

// NewIDaaSPamOSSV2CredentialsProvider reuses the supplied PAM credential provider.
func NewIDaaSPamOSSV2CredentialsProvider(p *IDaaSPamAlibabaCloudCredentialsProvider) *IDaaSPamOSSV2CredentialsProvider {
	return &IDaaSPamOSSV2CredentialsProvider{ossv2.FromProvider(p.source())}
}
