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
	endpoint, instanceId, credProvider, err := fromCoreFactory()
	if err != nil {
		return nil, err
	}
	return NewIDaaSPamAlibabaCloudCredentialsProvider(
		WithCredentialProvider(credProvider),
		WithDeveloperApiEndpoint(endpoint),
		WithIdaasInstanceId(instanceId),
		WithRoleArn(roleArn),
		WithUserAgentConfiguration(factory.GetHttpConfig()),
	)
}

// GetOSSV1CredentialsProvider 创建 OSS V1 SDK CredentialsProvider（便捷入口）。
// roleArn 留空时回退到环境变量 ALIBABA_CLOUD_ROLE_ARN（见 GetAlibabaCloudCredentialsProvider）。
func GetOSSV1CredentialsProvider(roleArn string) (*IDaaSPamOSSV1CredentialsProvider, error) {
	core, err := GetAlibabaCloudCredentialsProvider(roleArn)
	if err != nil {
		return nil, err
	}
	return NewIDaaSPamOSSV1CredentialsProvider(core), nil
}

// GetOSSV2CredentialsProvider 创建 OSS V2 SDK CredentialsProvider（便捷入口）。
// roleArn 留空时回退到环境变量 ALIBABA_CLOUD_ROLE_ARN（见 GetAlibabaCloudCredentialsProvider）。
func GetOSSV2CredentialsProvider(roleArn string) (*IDaaSPamOSSV2CredentialsProvider, error) {
	core, err := GetAlibabaCloudCredentialsProvider(roleArn)
	if err != nil {
		return nil, err
	}
	return NewIDaaSPamOSSV2CredentialsProvider(core), nil
}

// GetSLSCredentialsProvider 创建 SLS SDK CredentialsProvider（便捷入口）。
// roleArn 留空时回退到环境变量 ALIBABA_CLOUD_ROLE_ARN（见 GetAlibabaCloudCredentialsProvider）。
func GetSLSCredentialsProvider(roleArn string) (*IDaaSPamSLSCredentialsProvider, error) {
	core, err := GetAlibabaCloudCredentialsProvider(roleArn)
	if err != nil {
		return nil, err
	}
	return NewIDaaSPamSLSCredentialsProvider(core), nil
}
