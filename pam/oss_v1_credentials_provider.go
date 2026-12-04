package pam

import "github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/ossv1"

type ossv1Provider = ossv1.Provider

// IDaaSPamOSSV1CredentialsProvider adapts PAM credentials to the OSSV1 SDK.
type IDaaSPamOSSV1CredentialsProvider struct {
	*ossv1Provider
}

// NewIDaaSPamOSSV1CredentialsProvider reuses the supplied PAM credential provider.
func NewIDaaSPamOSSV1CredentialsProvider(p *IDaaSPamAlibabaCloudCredentialsProvider) *IDaaSPamOSSV1CredentialsProvider {
	return &IDaaSPamOSSV1CredentialsProvider{ossv1.FromProvider(p.source())}
}
