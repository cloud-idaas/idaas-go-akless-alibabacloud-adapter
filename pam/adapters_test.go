package pam

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
)

// initCoreFactoryForTest uses an explicit token endpoint fixture for synchronous init.
func initCoreFactoryForTest(t *testing.T) {
	t.Helper()
	initCoreFactoryWithEndpoint(t, "pam.example.com")
}

func initCoreFactoryWithEndpoint(t *testing.T, endpoint string) {
	t.Helper()
	factory.Reset()
	t.Cleanup(factory.Reset)
	t.Setenv("IDAAS_TEST_CLIENT_SECRET", "fixture-secret")
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"fixture","token_type":"Bearer","expires_in":3600}`))
	}))
	t.Cleanup(tokenServer.Close)
	cfg := &config.IDaaSClientConfig{
		AllowInsecureEndpoint: true,
		ClientId:              "client-test",
		Scope:                 "a|read",
		InstanceId:            "inst-test",
		IssuerEndpoint:        tokenServer.URL,
		TokenEndpoint:         tokenServer.URL + "/token",
		DeveloperApiEndpoint:  endpoint,
		AuthnConfiguration: &config.IdentityAuthenticationConfiguration{
			IdentityType:           enums.AuthenticationIdentityClient,
			AuthnMethod:            enums.TokenAuthnMethodClientSecretPost,
			ClientSecretEnvVarName: "IDAAS_TEST_CLIENT_SECRET",
		},
	}
	if err := factory.InitWithConfig(cfg); err != nil {
		t.Fatalf("initialize core factory: %v", err)
	}
}

// --- 包级便捷构造函数（依赖核心 SDK 单例）---

func TestFactory_PackageLevelGetters(t *testing.T) {
	initCoreFactoryForTest(t)
	roleArn := "acs:ram::123:role/demo"

	// 包级便捷函数（单参 roleArn，其余从核心 SDK Factory 单例取）。
	if p, err := GetAlibabaCloudCredentialsProvider(roleArn); err != nil {
		t.Errorf("GetAlibabaCloudCredentialsProvider: %v", err)
	} else if p == nil {
		t.Error("expected non-nil provider")
	}
	if p, err := GetOSSV1CredentialsProvider(roleArn); err != nil {
		t.Errorf("GetOSSV1CredentialsProvider: %v", err)
	} else if p == nil {
		t.Error("expected non-nil")
	}
	if p, err := GetOSSV2CredentialsProvider(roleArn); err != nil {
		t.Errorf("GetOSSV2CredentialsProvider: %v", err)
	} else if p == nil {
		t.Error("expected non-nil")
	}
	if p, err := GetSLSCredentialsProvider(roleArn); err != nil {
		t.Errorf("GetSLSCredentialsProvider: %v", err)
	} else if p == nil {
		t.Error("expected non-nil")
	}
}

func TestFactoryWithOptionsSendsDuration(t *testing.T) {
	initCoreFactoryWithEndpoint(t, "")
	role := "acs:ram::123:role/demo"
	body := pamSuccessBody(time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	requests := make(chan string, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sdkVersion != "" && !strings.Contains(r.UserAgent(), "idaas-go-akless-alibabacloud-adapter/"+sdkVersion) {
			t.Error("the PAM User-Agent did not include the legacy linker stamp")
		}
		requests <- r.URL.Query().Get("durationSeconds")
		_, _ = w.Write(body)
	}))
	defer server.Close()
	options := []CredentialsProviderOption{WithDeveloperApiEndpoint(server.URL), WithDurationSeconds(1800)}

	generic, err := GetAlibabaCloudCredentialsProviderWithOptions(role, options...)
	if err != nil {
		t.Fatal(err)
	}
	defer generic.Close()
	if _, err := generic.GetStsCredential(); err != nil {
		t.Fatal(err)
	}

	ossV1, err := GetOSSV1CredentialsProviderWithOptions(role, options...)
	if err != nil {
		t.Fatal(err)
	}
	defer ossV1.Close()
	if _, err := ossV1.GetCredentialsE(); err != nil {
		t.Fatal(err)
	}

	ossV2, err := GetOSSV2CredentialsProviderWithOptions(role, options...)
	if err != nil {
		t.Fatal(err)
	}
	defer ossV2.Close()
	if _, err := ossV2.GetCredentials(context.Background()); err != nil {
		t.Fatal(err)
	}

	sls, err := GetSLSCredentialsProviderWithOptions(role, options...)
	if err != nil {
		t.Fatal(err)
	}
	defer sls.Close()
	if _, err := sls.GetCredentials(); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 4 {
		t.Fatalf("PAM calls = %d, want 4", len(requests))
	}
	for i := 0; i < 4; i++ {
		if duration := <-requests; duration != "1800" {
			t.Errorf("PAM call %d: durationSeconds = %q, want 1800", i+1, duration)
		}
	}
}

// 全参/高级构造器（不依赖单例）：functional-options 构造各适配器成功。
func TestFactory_AdvancedConstructor(t *testing.T) {
	initCoreFactoryForTest(t)
	cp, err := factory.GetIDaaSCredentialProvider()
	if err != nil {
		t.Fatal(err)
	}
	roleArn := "acs:ram::123:role/demo"

	core, err := NewIDaaSPamAlibabaCloudCredentialsProvider(
		WithCredentialProvider(cp),
		WithDeveloperApiEndpoint("pam.example.com"),
		WithIdaasInstanceId("inst-123"),
		WithRoleArn(roleArn),
	)
	if err != nil {
		t.Fatalf("NewIDaaSPamAlibabaCloudCredentialsProvider: %v", err)
	}
	if core == nil || core.GetRoleArn() != roleArn {
		t.Errorf("unexpected core provider: %+v", core)
	}

	if p := NewIDaaSPamOSSV1CredentialsProvider(core); p == nil {
		t.Error("expected non-nil OSS V1")
	}
	if p := NewIDaaSPamOSSV2CredentialsProvider(core); p == nil {
		t.Error("expected non-nil OSS V2")
	}
	if p := NewIDaaSPamSLSCredentialsProvider(core); p == nil {
		t.Error("expected non-nil SLS")
	}
}

// 通用辅助：构造一个 fake-backed 通用 provider。
func newFakeBackedProvider(t *testing.T, statusCode int, body []byte) *IDaaSPamAlibabaCloudCredentialsProvider {
	t.Helper()
	initCoreFactoryForTest(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(statusCode)
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	p, err := GetAlibabaCloudCredentialsProviderWithOptions("role", WithDeveloperApiEndpoint(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// --- OSS V1 ---

func TestOSSV1_GetCredentialsE_Success(t *testing.T) {
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	core := newFakeBackedProvider(t, 200, pamSuccessBody(exp))
	v1 := NewIDaaSPamOSSV1CredentialsProvider(core)

	cred, err := v1.GetCredentialsE()
	if err != nil {
		t.Fatalf("GetCredentialsE err: %v", err)
	}
	if cred.GetAccessKeyID() != "AKID123" || cred.GetAccessKeySecret() != "SK123" || cred.GetSecurityToken() != "ST123" {
		t.Errorf("unexpected oss v1 cred: %+v", cred)
	}
}

func TestOSSV1_GetCredentialsE_Error(t *testing.T) {
	core := newFakeBackedProvider(t, 500, []byte(`{"error":"internal","error_description":"boom"}`))
	v1 := NewIDaaSPamOSSV1CredentialsProvider(core)

	_, err := v1.GetCredentialsE()
	if err == nil {
		t.Fatal("expected error")
	}
	var se *sdkerrors.ServerError
	if !errors.As(err, &se) {
		t.Fatalf("expected *ServerError, got %T: %v", err, err)
	}
}

func TestOSSV1_GetCredentials_BestEffort(t *testing.T) {
	core := newFakeBackedProvider(t, 500, []byte(`{"error":"internal","error_description":"boom"}`))
	v1 := NewIDaaSPamOSSV1CredentialsProvider(core)

	// GetCredentials (无 error 返回) 失败时返回空凭证，不应 panic。
	cred := v1.GetCredentials()
	if cred.GetAccessKeyID() != "" {
		t.Errorf("expected empty on error, got %q", cred.GetAccessKeyID())
	}
}

// --- OSS V2 ---

func TestOSSV2_GetCredentials_Success(t *testing.T) {
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	core := newFakeBackedProvider(t, 200, pamSuccessBody(exp))
	v2 := NewIDaaSPamOSSV2CredentialsProvider(core)

	cred, err := v2.GetCredentials(context.Background())
	if err != nil {
		t.Fatalf("GetCredentials err: %v", err)
	}
	if cred.AccessKeyID != "AKID123" || cred.AccessKeySecret != "SK123" || cred.SecurityToken != "ST123" {
		t.Errorf("unexpected oss v2 cred: %+v", cred)
	}
	if cred.Expires == nil {
		t.Error("expected Expires set")
	}
}

func TestOSSV2_GetCredentials_Error(t *testing.T) {
	core := newFakeBackedProvider(t, 404, []byte(`{"code":"RoleNotFound","message":"no role"}`))
	v2 := NewIDaaSPamOSSV2CredentialsProvider(core)

	_, err := v2.GetCredentials(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
	var ce *sdkerrors.ClientError
	if !errors.As(err, &ce) {
		t.Fatalf("expected *ClientError, got %T: %v", err, err)
	}
}

// --- SLS ---

func TestSLS_GetCredentials_Success(t *testing.T) {
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	core := newFakeBackedProvider(t, 200, pamSuccessBody(exp))
	s := NewIDaaSPamSLSCredentialsProvider(core)

	cred, err := s.GetCredentials()
	if err != nil {
		t.Fatalf("GetCredentials err: %v", err)
	}
	if cred.AccessKeyID != "AKID123" || cred.AccessKeySecret != "SK123" || cred.SecurityToken != "ST123" {
		t.Errorf("unexpected sls cred: %+v", cred)
	}
}

func TestSLS_GetCredentials_Error(t *testing.T) {
	core := newFakeBackedProvider(t, 500, []byte(`{"error":"internal","error_description":"boom"}`))
	s := NewIDaaSPamSLSCredentialsProvider(core)

	_, err := s.GetCredentials()
	if err == nil {
		t.Fatal("expected error")
	}
	var se *sdkerrors.ServerError
	if !errors.As(err, &se) {
		t.Fatalf("expected *ServerError, got %T: %v", err, err)
	}
}

// --- 工厂 ---

// 全参构造器的参数校验：nil credentialProvider 应 fail-fast（不调 PAM、不依赖单例）。
func TestFactory_AdvancedConstructorValidation(t *testing.T) {
	if _, err := NewIDaaSPamAlibabaCloudCredentialsProvider(
		WithCredentialProvider(nil),
		WithDeveloperApiEndpoint("pam.example.com"),
		WithIdaasInstanceId("inst-123"),
		WithRoleArn("acs:ram::123:role/demo"),
	); err == nil {
		t.Fatal("expected error for nil credentialProvider")
	}
}

// 便捷函数 roleArn 环境变量兜底：传空 roleArn + env 已设 → 取 env；env 空 → 错误。
func TestFactory_RoleArnEnvFallback(t *testing.T) {
	initCoreFactoryForTest(t)

	// env 已设 + 传空 roleArn → 成功，roleArn 取自 env。
	t.Setenv(constants.RoleArnEnvVar, "acs:ram::env:role/fallback")
	p, err := GetAlibabaCloudCredentialsProvider("")
	if err != nil {
		t.Fatalf("env fallback should satisfy roleArn: %v", err)
	}
	if p.GetRoleArn() != "acs:ram::env:role/fallback" {
		t.Errorf("roleArn=%q, want env value", p.GetRoleArn())
	}

	// env 空 + 传空 roleArn → ConfigError。
	t.Setenv(constants.RoleArnEnvVar, "")
	if _, err := GetAlibabaCloudCredentialsProvider(""); err == nil {
		t.Error("expected error when roleArn and env both empty")
	}
}

func TestFactory_PackageFunctionsExist(t *testing.T) {
	// 编译期保证 4 个包级便捷函数存在且可调用。
	_ = GetAlibabaCloudCredentialsProvider
	_ = GetOSSV1CredentialsProvider
	_ = GetOSSV2CredentialsProvider
	_ = GetSLSCredentialsProvider
}

func pamSuccessBody(expiration string) []byte {
	return []byte(`{"cloudAccountRoleAccessCredential":{"alibabaCloudStsToken":{"accessKeyId":"AKID123","accessKeySecret":"SK123","securityToken":"ST123","expiration":"` + expiration + `"}}}`)
}

// --- OSS V2 适配器透传 ctx ---

func TestOSSV2Provider_PropagatesCallerContext(t *testing.T) {
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	core := newFakeBackedProvider(t, 200, pamSuccessBody(exp))
	ossV2 := NewIDaaSPamOSSV2CredentialsProvider(core)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ossV2.GetCredentials(ctx); err == nil {
		t.Fatal("canceled ctx should surface as an error")
	}
}

// 覆盖 OSS V1 GetCredentials (非 E) 成功分支。
func TestOSSV1_GetCredentials_Success(t *testing.T) {
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	core := newFakeBackedProvider(t, 200, pamSuccessBody(exp))
	v1 := NewIDaaSPamOSSV1CredentialsProvider(core)
	cred := v1.GetCredentials()
	if cred.GetAccessKeyID() != "AKID123" {
		t.Errorf("expected AKID123, got %q", cred.GetAccessKeyID())
	}
}
