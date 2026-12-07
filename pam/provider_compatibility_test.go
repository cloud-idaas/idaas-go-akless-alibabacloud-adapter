package pam

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/ossv2"
	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/provider"
)

func TestLegacyProviderTypeIdentity(t *testing.T) {
	const packagePath = "github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/pam"
	var p IDaaSPamAlibabaCloudCredentialsProvider
	option := reflect.TypeOf(WithRoleArn(""))
	for _, typ := range []reflect.Type{reflect.TypeOf(p), option, option.In(0).Elem()} {
		if typ.PkgPath() != packagePath {
			t.Fatalf("%s belongs to %s, want %s", typ, typ.PkgPath(), packagePath)
		}
	}
	if p.GetRoleArn() != "" || p.GetIdaasInstanceId() != "" || p.GetDeveloperApiEndpoint() != "" ||
		p.GetConnectTimeout() != 0 || p.GetReadTimeout() != 0 || p.Close() != nil {
		t.Fatal("zero-value configuration or Close changed")
	}
}

func TestLegacyProviderSharesCredentialsWithServicePackage(t *testing.T) {
	var calls atomic.Int32
	body := pamSuccessBody(time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Query().Get("durationSeconds") != "1800" {
			t.Error("the last duration option did not reach PAM")
		}
		_, _ = w.Write(body)
	}))
	defer server.Close()
	initCoreFactoryWithEndpoint(t, server.URL)
	p, err := GetAlibabaCloudCredentialsProviderWithOptions(
		"test-role",
		WithDurationSeconds(900),
		WithDurationSeconds(1800),
		WithUnsafeIgnoreSSLCert(false),
		WithUseEnvProxy(false),
		WithUseHttpsProxy(false),
		WithHttpsProxy(""),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	model, err := p.GetCredential()
	if err != nil || model == nil || model.AccessKeyId == nil || model.AccessKeySecret == nil || model.SecurityToken == nil {
		t.Fatal("the credentials-go model is incomplete")
	}
	v2 := ossv2.FromProvider((*provider.IDaaSPamAlibabaCloudCredentialsProvider)(p))
	cred, err := v2.GetCredentials(context.Background())
	if err != nil || cred.AccessKeyID != *model.AccessKeyId || cred.AccessKeySecret != *model.AccessKeySecret || cred.SecurityToken != *model.SecurityToken {
		t.Fatal("the service adapter returned a different credential")
	}
	for _, accessor := range []func() (*string, error){p.GetAccessKeyId, p.GetAccessKeySecret, p.GetSecurityToken} {
		value, err := accessor()
		if err != nil || value == nil || *value == "" {
			t.Fatal("the credentials-go accessor did not return the cached value")
		}
	}
	if _, err := p.GetStsCredential(); err != nil || calls.Load() != 1 {
		t.Fatal("the legacy and service providers must use a single PAM cache")
	}
	if p.GetOIDCToken() != "" || p.GetType() == nil || p.GetBearerToken() == nil {
		t.Fatal("the legacy credentials-go metadata changed")
	}
	for _, rendered := range []string{fmt.Sprintf("%+v", p), fmt.Sprintf("%#v", *p)} {
		if strings.Contains(rendered, server.URL) || !strings.Contains(rendered, "redacted") {
			t.Fatal("formatter exposed provider details")
		}
	}
}
