package pam

import "github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/sls"

type slsProvider = sls.Provider

// IDaaSPamSLSCredentialsProvider adapts PAM credentials to the SLS SDK.
type IDaaSPamSLSCredentialsProvider struct {
	*slsProvider
}

// NewIDaaSPamSLSCredentialsProvider reuses the supplied PAM credential provider.
func NewIDaaSPamSLSCredentialsProvider(p *IDaaSPamAlibabaCloudCredentialsProvider) *IDaaSPamSLSCredentialsProvider {
	return &IDaaSPamSLSCredentialsProvider{sls.FromProvider(p.source())}
}
