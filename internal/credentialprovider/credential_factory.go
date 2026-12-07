package credentialprovider

import (
	"reflect"

	sdkconstants "github.com/cloud-idaas/idaas-go-core-sdk/constants"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

// GetAlibabaCloudCredentialsProvider 创建通用 credentials-go Credential 凭证提供者（便捷入口）。
//
// 仅需传入 roleArn，其余参数（developerApiEndpoint / idaasInstanceId / credentialProvider）
// 从已初始化的核心 SDK Factory 单例自动获取。roleArn 留空时回退到环境变量
// ALIBABA_CLOUD_ROLE_ARN（constants.RoleArnEnvVar，对齐 Java/Python）。多实例等高级
// 场景请用全参构造器 NewIDaaSPamAlibabaCloudCredentialsProvider(With*...)。
func GetAlibabaCloudCredentialsProvider(roleArn string) (*IDaaSPamAlibabaCloudCredentialsProvider, error) {
	return GetAlibabaCloudCredentialsProviderWithOptions(roleArn)
}

// GetAlibabaCloudCredentialsProviderWithOptions 从已初始化的 Core SDK 工厂获取默认配置。
// 显式 HTTP 需 Core 配置 allowInsecureEndpoint。覆盖实例时须传入目标实例的凭据来源。
// 无需 Core 工厂时，使用 NewIDaaSPamAlibabaCloudCredentialsProvider。
func GetAlibabaCloudCredentialsProviderWithOptions(roleArn string, options ...CredentialsProviderOption) (*IDaaSPamAlibabaCloudCredentialsProvider, error) {
	credProvider, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		return nil, err
	}
	coreConfig := factory.GetInstance().GetConfig()
	if coreConfig == nil {
		return nil, sdkerrors.NewConfigError(sdkconstants.IDaaSCredentialProviderFactoryNotInit, "Core factory configuration is unavailable", nil)
	}
	defaults := []CredentialsProviderOption{
		WithDeveloperApiEndpoint(coreConfig.DeveloperApiEndpoint),
		WithIdaasInstanceId(coreConfig.InstanceId),
		WithRoleArn(roleArn),
		WithUserAgentConfiguration(coreConfig.HttpConfiguration),
	}
	if coreConfig.HttpConfiguration != nil {
		if coreConfig.HttpConfiguration.ConnectTimeout > 0 {
			defaults = append(defaults, WithConnectTimeout(coreConfig.HttpConfiguration.ConnectTimeout))
		}
		if coreConfig.HttpConfiguration.ReadTimeout > 0 {
			defaults = append(defaults, WithReadTimeout(coreConfig.HttpConfiguration.ReadTimeout))
		}
	}
	// 先应用环境代理选项（它会清空显式设置），再恢复 Core 快照中的显式代理开关和地址。
	proxyCfg := factory.GetProxyConfig()
	if proxyCfg != nil {
		if proxyCfg.UseEnvProxy != nil {
			defaults = append(defaults, WithUseEnvProxy(*proxyCfg.UseEnvProxy))
		}
		if proxyCfg.UseHttpsProxy != nil {
			defaults = append(defaults, WithUseHttpsProxy(*proxyCfg.UseHttpsProxy))
		}
		if proxyCfg.HttpsProxy != nil && (proxyCfg.UseHttpsProxy == nil || *proxyCfg.UseHttpsProxy) {
			defaults = append(defaults, WithHttpsProxy(*proxyCfg.HttpsProxy))
		}
	}
	cfg := applyCredentialsProviderOptions(append(defaults, options...))
	cfg.requireHTTPS = !coreConfig.AllowInsecureEndpoint
	if !cfg.credentialSourceSet {
		if coreConfig.InstanceId != "" && cfg.idaasInstanceId != coreConfig.InstanceId {
			return nil, sdkerrors.NewConfigError("InvalidParameter", "changing idaasInstanceId requires a credential source for the target instance", nil)
		}
		cfg.credentialProvider = credProvider
	}
	return newAlibabaCloudCredentialsProvider(cfg)
}

// Normalize interfaces containing a typed nil before using a source or its result.
func nonNilCredential[T any](source T) T {
	value := reflect.ValueOf(source)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		if value.IsNil() {
			var zero T
			return zero
		}
	}
	return source
}
