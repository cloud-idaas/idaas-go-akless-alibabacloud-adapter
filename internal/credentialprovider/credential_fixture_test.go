package credentialprovider

import (
	"context"
	"strconv"

	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

// fakeIDaaSCredential 满足 credential.IDaaSCredential 接口。
type fakeIDaaSCredential struct{ token string }

func (f *fakeIDaaSCredential) GetAccessToken() string  { return f.token }
func (f *fakeIDaaSCredential) GetTokenType() string    { return "Bearer" }
func (f *fakeIDaaSCredential) GetExpiresIn() int64     { return 3600 }
func (f *fakeIDaaSCredential) GetScope() string        { return "urn:cloud:idaas:pam|.all" }
func (f *fakeIDaaSCredential) GetRefreshToken() string { return "" }

// String 实现 credential.IDaaSCredential（core SDK v0.1.0-beta.1 新增的 Stringer 兜底）：
// 返回脱敏摘要，明文 token 一律不外泄。
func (f *fakeIDaaSCredential) String() string {
	return "fakeIDaaSCredential{token: <redacted len=" + strconv.Itoa(len(f.token)) + ">}"
}

// fakeIDaaSCredentialProvider 满足 provider.IDaaSCredentialProvider 接口。
// err 非空时 GetCredential 返回错误（用于错误分支注入）。
type fakeIDaaSCredentialProvider struct {
	token string
	err   error
}

func (f *fakeIDaaSCredentialProvider) GetCredential() (credential.IDaaSCredential, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &fakeIDaaSCredential{token: f.token}, nil
}

// GetCredentialWithContext 实现 provider.IDaaSCredentialProvider
// （core SDK v0.1.0-beta.1 新增方法）。
func (f *fakeIDaaSCredentialProvider) GetCredentialWithContext(_ context.Context) (credential.IDaaSCredential, error) {
	return f.GetCredential()
}

var (
	_ provider.IDaaSCredentialProvider = (*fakeIDaaSCredentialProvider)(nil)
	_ credential.IDaaSCredential       = (*fakeIDaaSCredential)(nil)
)
