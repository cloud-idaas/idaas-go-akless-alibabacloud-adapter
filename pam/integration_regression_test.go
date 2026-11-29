//go:build integration

package pam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

type integrationRoundTripFunc func(*http.Request) (*http.Response, error)

func (f integrationRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type integrationErrorReader struct{}

func (integrationErrorReader) Read([]byte) (int, error) {
	return 0, errors.New("synthetic-response-secret")
}

func TestIntegrationRegression_ECSResponseSafety(t *testing.T) {
	const secret = "synthetic-response-secret"
	for _, tc := range []struct {
		name   string
		status int
		body   string
		fail   string
		want   string
		total  int
	}{
		{name: "transport", fail: "transport", want: "ECS request failed"},
		{name: "read", status: 200, fail: "read", want: "read ECS response failed (HTTP 200)"},
		{name: "HTTP error", status: 403, body: secret, want: "ECS API returned HTTP 403"},
		{name: "redirect", status: 302, want: "ECS API returned HTTP 302"},
		{name: "invalid JSON", status: 200, body: secret, want: "invalid ECS response"},
		{name: "API error", status: 200, body: `{"Code":"Synthetic.Error","Message":"` + secret + `"}`, want: "ECS returned an API error"},
		{name: "missing count", status: 200, body: `{}`, want: "ECS response has no valid TotalCount"},
		{name: "negative count", status: 200, body: `{"TotalCount":-1}`, want: "ECS response has no valid TotalCount"},
		{name: "invalid count", status: 200, body: `{"TotalCount":"` + secret + `"}`, want: "invalid ECS response"},
		{name: "empty account", status: 200, body: `{"TotalCount":0}`, total: 0},
		{name: "instances", status: 200, body: `{"TotalCount":42}`, total: 42},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = old })
			calls := 0
			http.DefaultTransport = integrationRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				query := r.URL.Query()
				if r.URL.Host != "ecs.cn-hangzhou.aliyuncs.com" || query.Get("Action") != "DescribeInstances" || query.Get("Signature") == "" || query.Get("SecurityToken") != "synthetic-sts" {
					t.Error("signed ECS request is incomplete")
				}
				if tc.fail == "transport" {
					return nil, errors.New(secret)
				}
				body := io.NopCloser(strings.NewReader(tc.body))
				if tc.fail == "read" {
					body = io.NopCloser(integrationErrorReader{})
				}
				return &http.Response{StatusCode: tc.status, Body: body, Header: http.Header{"Location": {"https://redirect.invalid/"}}, Request: r}, nil
			})
			total, err := ecsRpcV1Get("cn-hangzhou", "DescribeInstances", map[string]string{"Version": "2014-05-26"}, "synthetic-id", "synthetic-secret", "synthetic-sts")
			if calls != 1 {
				t.Fatal("ECS requests must not follow redirects")
			}
			if tc.want == "" {
				if err != nil || fmt.Sprint(total) != fmt.Sprint(tc.total) {
					t.Fatal("valid ECS response was not accepted")
				}
				return
			}
			if err == nil || err.Error() != tc.want || errors.Unwrap(err) != nil {
				t.Fatalf("expected safe ECS failure %q, got error type %T", tc.want, err)
			}
			for _, marker := range []string{secret, "synthetic-id", "synthetic-secret", "synthetic-sts", "Signature="} {
				if strings.Contains(fmt.Sprintf("%+v", err), marker) {
					t.Error("ECS diagnostics expose credential material")
				}
			}
		})
	}
}

func TestIntegrationRegression_MissingRoleClassification(t *testing.T) {
	expected := sdkerrors.NewClientError("cloud_account_role_not_found", "synthetic", nil)
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"expected", expected, true},
		{"wrapped", fmt.Errorf("wrapped: %w", expected), true},
		{"success", nil, false},
		{"transport", errors.New("synthetic transport failure"), false},
		{"wrong business code", sdkerrors.NewClientError("unauthorized_scope", "synthetic", nil), false},
		{"wrong error type", sdkerrors.NewServerError("cloud_account_role_not_found", "synthetic", 503, nil), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if isExpectedMissingRoleError(tc.err) != tc.want {
				t.Fatal("missing-role assertion accepted the wrong outcome")
			}
		})
	}
}

func TestIntegrationRegression_SLSProbeMode(t *testing.T) {
	denied := errors.New("denied by sts or ram")
	for _, tc := range []struct {
		name, endpoint string
		err            error
		want           bool
	}{
		{"default probe", "", denied, true},
		{"blank probe", " \t", denied, true},
		{"explicit endpoint", "https://sls.example.com", denied, false},
		{"success", "", nil, false},
		{"unrelated failure", "", errors.New("synthetic transport failure"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if isSlsProbeDenial(tc.endpoint, tc.err) != tc.want {
				t.Fatal("SLS probe allowance does not match the configured mode")
			}
		})
	}
}

// Each child runs the actual live-test entry point against local, synthetic services.
func runIntegrationRegressionChild(t *testing.T, target, endpoint, slsEndpoint string, wantPass bool) {
	t.Helper()
	config := map[string]interface{}{
		"clientId": "app_regression", "idaasInstanceId": "idaas_regression",
		"issuer": endpoint, "tokenEndpoint": endpoint + "/token", "developerApiEndpoint": endpoint,
		"scope": "urn:cloud:idaas:pam|.all", "allowInsecureEndpoint": true,
		"authnConfiguration": map[string]string{
			"identityType": "client", "authnMethod": "client_secret_basic",
			"clientSecretEnvVarName": "AKLESS_REGRESSION_SECRET",
		},
	}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cloud_idaas.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, executable, "-test.run=^"+target+"$", "-test.v")
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "IDAAS_") || strings.HasPrefix(key, "CLOUD_IDAAS_") || strings.HasPrefix(key, "ALIBABA_CLOUD_") || strings.HasPrefix(key, "AKLESS_") || key == "SLS_ENDPOINT" {
			continue
		}
		command.Env = append(command.Env, entry)
	}
	command.Env = append(command.Env,
		"IDAAS_INTEGRATION=on", "CLOUD_IDAAS_CONFIG_PATH="+path,
		"ALIBABA_CLOUD_ROLE_ARN=acs:ram::0000000000000000:role/synthetic",
		"AKLESS_REGRESSION_SECRET=synthetic-client-secret", "SLS_ENDPOINT="+slsEndpoint)
	output, err := command.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatal("local integration regression timed out")
	}
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		t.Fatalf("failed to start integration regression (%T)", err)
	}
	if strings.Contains(string(output), "WARNING: DATA RACE") || strings.Contains(string(output), "panic:") {
		t.Fatal("integration subprocess reported a race or panic")
	}
	if exitErr != nil && exitErr.ExitCode() != 1 {
		t.Fatal("integration subprocess exited without a normal test failure")
	}
	if (err == nil) != wantPass {
		t.Fatalf("integration entry point pass=%t, want %t", err == nil, wantPass)
	}
	for _, marker := range []string{"synthetic-client-secret", "SK123", "ST123"} {
		if strings.Contains(string(output), marker) {
			t.Fatal("integration output exposes credential material")
		}
	}
}

func TestIntegrationRegression_MissingRoleEntryPoint(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		status     int
		wantPass   bool
	}{
		{"missing role", "cloud_account_role_not_found", 404, true},
		{"PAM outage", "synthetic_outage", 503, false},
		{"wrong business error", "unauthorized_scope", 403, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var tokens, pamRequests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					tokens.Add(1)
					fmt.Fprint(w, `{"access_token":"synthetic-token","token_type":"Bearer","expires_in":300,"scope":"urn:cloud:idaas:pam|.all"}`)
					return
				}
				pamRequests.Add(1)
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": tc.code})
			}))
			defer server.Close()
			runIntegrationRegressionChild(t, "TestIntegration_InvalidRoleArn_Error", server.URL, "", tc.wantPass)
			if tokens.Load() != 1 || pamRequests.Load() != 1 {
				t.Fatal("regression must reach PAM after a successful token exchange")
			}
		})
	}
}

func TestIntegrationRegression_SLSEntryPoint(t *testing.T) {
	for _, denied := range []bool{false, true} {
		t.Run(fmt.Sprintf("denied=%t", denied), func(t *testing.T) {
			var tokens, pamRequests, slsRequests atomic.Int32
			pamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					tokens.Add(1)
					fmt.Fprint(w, `{"access_token":"synthetic-token","token_type":"Bearer","expires_in":300,"scope":"urn:cloud:idaas:pam|.all"}`)
					return
				}
				pamRequests.Add(1)
				_, _ = w.Write(pamSuccessBody(time.Now().Add(time.Hour).UTC().Format(time.RFC3339)))
			}))
			defer pamServer.Close()
			slsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				slsRequests.Add(1)
				w.Header().Set("Content-Type", "application/json")
				if denied {
					w.WriteHeader(403)
					fmt.Fprint(w, `{"errorCode":"Unauthorized","errorMessage":"denied by sts or ram"}`)
					return
				}
				fmt.Fprint(w, `{"projects":[]}`)
			}))
			defer slsServer.Close()
			runIntegrationRegressionChild(t, "TestIntegration_SLS_ListProjects", pamServer.URL, slsServer.URL, !denied)
			if tokens.Load() != 1 || pamRequests.Load() != 1 || slsRequests.Load() != 1 {
				t.Fatal("regression must reach SLS after a successful token and STS exchange")
			}
		})
	}
}
