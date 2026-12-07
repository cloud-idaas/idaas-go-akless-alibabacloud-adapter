package provider_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aliyun/credentials-go/credentials"
	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/provider"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
)

type tokenSource struct{}

func (tokenSource) GetOidcToken() (string, error) { return "fixture-token", nil }
func (s tokenSource) GetOidcTokenWithContext(context.Context) (string, error) {
	return s.GetOidcToken()
}

var _ credentials.Credential = (*provider.IDaaSPamAlibabaCloudCredentialsProvider)(nil)

func TestLightweightProvider(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-token" || r.URL.Query().Get("durationSeconds") != "1800" {
			t.Error("unexpected PAM request")
		}
		err := json.NewEncoder(w).Encode(map[string]any{
			"cloudAccountRoleAccessCredential": map[string]any{
				"alibabaCloudStsToken": map[string]string{
					"accessKeyId": "fixture-id", "accessKeySecret": "fixture-secret",
					"securityToken": "fixture-session", "expiration": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				},
			},
		})
		if err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	p, err := provider.NewIDaaSPamAlibabaCloudCredentialsProvider(
		provider.WithDeveloperApiEndpoint(server.URL), provider.WithIdaasInstanceId("instance"),
		provider.WithRoleArn("role"), provider.WithOidcTokenProvider(tokenSource{}),
		provider.WithDurationSeconds(1800), provider.WithFailureMode(enums.FailureModeStrict),
		provider.WithUnsafeIgnoreSSLCert(false), provider.WithUseEnvProxy(false),
		provider.WithUseHttpsProxy(false), provider.WithHttpsProxy(""),
		provider.WithPreflight(),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		for _, value := range []any{p, *p} {
			if strings.Contains(fmt.Sprintf(verb, value), server.URL) {
				t.Fatalf("provider formatting exposed its configuration with %s", verb)
			}
		}
	}
	model, err := p.GetCredential()
	if err != nil || model == nil || model.AccessKeyId == nil || *model.AccessKeyId != "fixture-id" {
		t.Fatal("credentials-go did not receive the expected cached credential")
	}
}
