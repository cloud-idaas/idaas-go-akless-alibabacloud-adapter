package pam

import (
	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/ossv1"
	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/ossv2"
	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/sls"
)

// GetOSSV1CredentialsProvider 创建 OSS V1 SDK CredentialsProvider（便捷入口）。
// roleArn 留空时回退到环境变量 ALIBABA_CLOUD_ROLE_ARN（见 GetAlibabaCloudCredentialsProvider）。
func GetOSSV1CredentialsProvider(roleArn string) (*IDaaSPamOSSV1CredentialsProvider, error) {
	return GetOSSV1CredentialsProviderWithOptions(roleArn)
}

// GetOSSV1CredentialsProviderWithOptions 创建支持自定义 STS 请求选项的 OSS V1 凭证提供者。
// 配置来源和选项优先级与 GetAlibabaCloudCredentialsProviderWithOptions 相同。
func GetOSSV1CredentialsProviderWithOptions(roleArn string, options ...CredentialsProviderOption) (*IDaaSPamOSSV1CredentialsProvider, error) {
	adapter, err := ossv1.New(roleArn, providerOptions(options)...)
	if err != nil {
		return nil, err
	}
	return &IDaaSPamOSSV1CredentialsProvider{adapter}, nil
}

// GetOSSV2CredentialsProvider 创建 OSS V2 SDK CredentialsProvider（便捷入口）。
// roleArn 留空时回退到环境变量 ALIBABA_CLOUD_ROLE_ARN（见 GetAlibabaCloudCredentialsProvider）。
func GetOSSV2CredentialsProvider(roleArn string) (*IDaaSPamOSSV2CredentialsProvider, error) {
	return GetOSSV2CredentialsProviderWithOptions(roleArn)
}

// GetOSSV2CredentialsProviderWithOptions 创建支持自定义 STS 请求选项的 OSS V2 凭证提供者。
// 配置来源和选项优先级与 GetAlibabaCloudCredentialsProviderWithOptions 相同。
func GetOSSV2CredentialsProviderWithOptions(roleArn string, options ...CredentialsProviderOption) (*IDaaSPamOSSV2CredentialsProvider, error) {
	adapter, err := ossv2.New(roleArn, providerOptions(options)...)
	if err != nil {
		return nil, err
	}
	return &IDaaSPamOSSV2CredentialsProvider{adapter}, nil
}

// GetSLSCredentialsProvider 创建 SLS SDK CredentialsProvider（便捷入口）。
// roleArn 留空时回退到环境变量 ALIBABA_CLOUD_ROLE_ARN（见 GetAlibabaCloudCredentialsProvider）。
func GetSLSCredentialsProvider(roleArn string) (*IDaaSPamSLSCredentialsProvider, error) {
	return GetSLSCredentialsProviderWithOptions(roleArn)
}

// GetSLSCredentialsProviderWithOptions 创建支持自定义 STS 请求选项的 SLS 凭证提供者。
// 配置来源和选项优先级与 GetAlibabaCloudCredentialsProviderWithOptions 相同。
func GetSLSCredentialsProviderWithOptions(roleArn string, options ...CredentialsProviderOption) (*IDaaSPamSLSCredentialsProvider, error) {
	adapter, err := sls.New(roleArn, providerOptions(options)...)
	if err != nil {
		return nil, err
	}
	return &IDaaSPamSLSCredentialsProvider{adapter}, nil
}
