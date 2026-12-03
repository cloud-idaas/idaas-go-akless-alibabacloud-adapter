package pam

import (
	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/constants"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

// fromCoreFactory 从已初始化的核心 SDK Factory 读取 endpoint/instanceId/credentialProvider。
// 工厂未初始化时透传错误，端点或实例 ID 为空时返回 InvalidParameter。
func fromCoreFactory() (endpoint, instanceId string, credProvider provider.IDaaSCredentialProvider, err error) {
	credProvider, err = factory.GetIDaaSCredentialProvider()
	if err != nil {
		return "", "", nil, err
	}
	endpoint = factory.GetDeveloperApiEndpoint()
	instanceId = factory.GetIDaaSInstanceId()
	if endpoint == "" || instanceId == "" {
		return "", "", nil, sdkerrors.NewConfigError(constants.InvalidParameter,
			"core SDK factory config missing developerApiEndpoint or idaasInstanceId, call factory.Init() first", nil)
	}
	return endpoint, instanceId, credProvider, nil
}

// GetAlibabaCloudCredentialsProvider 创建通用 credentials-go Credential 凭证提供者（便捷入口）。
//
// 仅需传入 roleArn，其余参数（developerApiEndpoint / idaasInstanceId / credentialProvider）
// 从已初始化的核心 SDK Factory 单例自动获取。roleArn 留空时回退到环境变量
// ALIBABA_CLOUD_ROLE_ARN（constants.RoleArnEnvVar，对齐 Java/Python）。多实例等高级
// 场景请用全参构造器 NewIDaaSPamAlibabaCloudCredentialsProvider(With*...)。
func GetAlibabaCloudCredentialsProvider(roleArn string) (*IDaaSPamAlibabaCloudCredentialsProvider, error) {
	return GetAlibabaCloudCredentialsProviderWithOptions(roleArn)
}

// GetAlibabaCloudCredentialsProviderWithOptions 需要先初始化 Core SDK 工厂并配置 PAM 端点和实例 ID。
// options 在 Core 配置和 roleArn 之后应用，可以覆盖这些值。WithDurationSeconds 可指定 STS 有效期。
// 无需 Core 工厂时，使用 NewIDaaSPamAlibabaCloudCredentialsProvider。
func GetAlibabaCloudCredentialsProviderWithOptions(roleArn string, options ...CredentialsProviderOption) (*IDaaSPamAlibabaCloudCredentialsProvider, error) {
	endpoint, instanceId, credProvider, err := fromCoreFactory()
	if err != nil {
		return nil, err
	}
	defaults := []CredentialsProviderOption{
		WithCredentialProvider(credProvider),
		WithDeveloperApiEndpoint(endpoint),
		WithIdaasInstanceId(instanceId),
		WithRoleArn(roleArn),
		WithUserAgentConfiguration(factory.GetHttpConfig()),
	}
	return NewIDaaSPamAlibabaCloudCredentialsProvider(append(defaults, options...)...)
}

// GetOSSV1CredentialsProvider 创建 OSS V1 SDK CredentialsProvider（便捷入口）。
// roleArn 留空时回退到环境变量 ALIBABA_CLOUD_ROLE_ARN（见 GetAlibabaCloudCredentialsProvider）。
func GetOSSV1CredentialsProvider(roleArn string) (*IDaaSPamOSSV1CredentialsProvider, error) {
	return GetOSSV1CredentialsProviderWithOptions(roleArn)
}

// GetOSSV1CredentialsProviderWithOptions 创建支持自定义 STS 请求选项的 OSS V1 凭证提供者。
// 配置来源和选项优先级与 GetAlibabaCloudCredentialsProviderWithOptions 相同。
func GetOSSV1CredentialsProviderWithOptions(roleArn string, options ...CredentialsProviderOption) (*IDaaSPamOSSV1CredentialsProvider, error) {
	core, err := GetAlibabaCloudCredentialsProviderWithOptions(roleArn, options...)
	if err != nil {
		return nil, err
	}
	return NewIDaaSPamOSSV1CredentialsProvider(core), nil
}

// GetOSSV2CredentialsProvider 创建 OSS V2 SDK CredentialsProvider（便捷入口）。
// roleArn 留空时回退到环境变量 ALIBABA_CLOUD_ROLE_ARN（见 GetAlibabaCloudCredentialsProvider）。
func GetOSSV2CredentialsProvider(roleArn string) (*IDaaSPamOSSV2CredentialsProvider, error) {
	return GetOSSV2CredentialsProviderWithOptions(roleArn)
}

// GetOSSV2CredentialsProviderWithOptions 创建支持自定义 STS 请求选项的 OSS V2 凭证提供者。
// 配置来源和选项优先级与 GetAlibabaCloudCredentialsProviderWithOptions 相同。
func GetOSSV2CredentialsProviderWithOptions(roleArn string, options ...CredentialsProviderOption) (*IDaaSPamOSSV2CredentialsProvider, error) {
	core, err := GetAlibabaCloudCredentialsProviderWithOptions(roleArn, options...)
	if err != nil {
		return nil, err
	}
	return NewIDaaSPamOSSV2CredentialsProvider(core), nil
}

// GetSLSCredentialsProvider 创建 SLS SDK CredentialsProvider（便捷入口）。
// roleArn 留空时回退到环境变量 ALIBABA_CLOUD_ROLE_ARN（见 GetAlibabaCloudCredentialsProvider）。
func GetSLSCredentialsProvider(roleArn string) (*IDaaSPamSLSCredentialsProvider, error) {
	return GetSLSCredentialsProviderWithOptions(roleArn)
}

// GetSLSCredentialsProviderWithOptions 创建支持自定义 STS 请求选项的 SLS 凭证提供者。
// 配置来源和选项优先级与 GetAlibabaCloudCredentialsProviderWithOptions 相同。
func GetSLSCredentialsProviderWithOptions(roleArn string, options ...CredentialsProviderOption) (*IDaaSPamSLSCredentialsProvider, error) {
	core, err := GetAlibabaCloudCredentialsProviderWithOptions(roleArn, options...)
	if err != nil {
		return nil, err
	}
	return NewIDaaSPamSLSCredentialsProvider(core), nil
}
