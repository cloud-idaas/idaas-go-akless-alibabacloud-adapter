package credentialprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/constants"
	sdkdomain "github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

type credentialSafetyLogger struct{ entries []string }

func (*credentialSafetyLogger) Debug(context.Context, string, ...interface{}) {}
func (*credentialSafetyLogger) Info(context.Context, string, ...interface{})  {}
func (l *credentialSafetyLogger) Warn(_ context.Context, msg string, kv ...interface{}) {
	l.entries = append(l.entries, msg+fmt.Sprint(kv...))
}
func (l *credentialSafetyLogger) Error(ctx context.Context, msg string, kv ...interface{}) {
	l.Warn(ctx, msg, kv...)
}

func TestRefreshCredential_DoesNotExposeSensitiveInputs(t *testing.T) {
	const secret = "synthetic-review-secret"
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		sourceErr error
		httpErr   error
	}{
		{name: "non-JSON body", status: 502, body: secret},
		{name: "credential body", status: 502, body: `{"accessKeySecret":"` + secret + `"}`},
		{name: "message", status: 401, body: `{"code":"invalid_token","message":"` + secret + `"}`},
		{name: "description", status: 400, body: `{"error":"invalid_request","error_description":"` + secret + `"}`},
		{name: "expiration", status: 200, body: string(pamSuccessBody(secret))},
		{name: "token source", sourceErr: errors.New(secret)},
		{name: "HTTP cause", httpErr: errors.New(secret)},
		{name: "wrapped cancellation", httpErr: fmt.Errorf("%s: %w", secret, context.Canceled)},
		{name: "wrapped deadline", httpErr: fmt.Errorf("%s: %w", secret, context.DeadlineExceeded)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProviderWithFake(t, &fakeHttpClient{
				resp: &sdkdomain.HttpResponse{StatusCode: tc.status, Body: []byte(tc.body)}, err: tc.httpErr,
			}, &fakeOidcTokenProvider{token: "synthetic-token", err: tc.sourceErr})
			log := &credentialSafetyLogger{}
			p.logger = log
			_, err := p.refreshCredential(context.Background())
			if err == nil {
				t.Fatal("expected refresh failure")
			}
			for cause := err; cause != nil; cause = errors.Unwrap(cause) {
				if strings.Contains(fmt.Sprintf("%+v", cause), secret) {
					t.Error("error chain exposes sensitive input")
				}
			}
			if strings.Contains(strings.Join(log.entries, "\n"), secret) {
				t.Error("logger exposes sensitive input")
			}
			if errors.Is(tc.httpErr, context.Canceled) && !errors.Is(err, context.Canceled) {
				t.Error("cancellation identity was lost")
			}
			if errors.Is(tc.httpErr, context.DeadlineExceeded) && !errors.Is(err, context.DeadlineExceeded) {
				t.Error("deadline identity was lost")
			}
		})
	}
}

func TestRefreshCredential_PreservesPamErrorCodes(t *testing.T) {
	const secret = "synthetic-response-secret"
	for _, tc := range []struct {
		code   string
		status int
	}{
		{"instance_not_found", 404},
		{"cloud_account_role_not_found", 404},
		{"cloud_account_role_not_enabled", 400},
		{"missing_access_token", 401},
		{"invalid_access_token", 401},
		{"unauthorized_scope", 403},
		{"authorization_rule_disallowed", 403},
		{"internal_error", 500},
		{"future_backend_error", 400},
		{"Future.ServiceError-v2", 503},
	} {
		for _, format := range []string{"oauth", "idaas"} {
			t.Run(tc.code+"/"+format, func(t *testing.T) {
				response := map[string]string{"accessKeySecret": secret, "request_id": "req-body"}
				wantID := "req-body"
				var headers map[string][]string
				if format == "idaas" {
					headers = map[string][]string{"x-idaas-request-id": {"req-header"}}
					// The valid body request ID takes precedence.
				}
				if format == "oauth" {
					response["error"], response["error_description"] = tc.code, secret
				} else {
					response["code"], response["message"] = tc.code, secret
				}
				body, err := json.Marshal(response)
				if err != nil {
					t.Fatal(err)
				}
				p := newProviderWithFake(t, &fakeHttpClient{resp: &sdkdomain.HttpResponse{StatusCode: tc.status, Body: body, Headers: headers}}, &fakeOidcTokenProvider{token: "synthetic-token"})
				log := &credentialSafetyLogger{}
				p.logger = log
				_, err = p.GetStsCredential()
				mapped, ok := sdkerrors.AsIDaaSError(err)
				if !ok || mapped.ErrorCode() != tc.code {
					t.Fatalf("PAM code must pass through unchanged: want %q, got %v", tc.code, err)
				}
				if mapped.RequestId() != wantID {
					t.Errorf("request ID = %q, want %q", mapped.RequestId(), wantID)
				}
				if mapped.ErrorMessage() != fmt.Sprintf("PAM API returned status %d", tc.status) {
					t.Error("error description must be generated locally")
				}
				if tc.status >= 500 {
					var serverErr *sdkerrors.ServerError
					if !errors.As(err, &serverErr) || serverErr.StatusCode != tc.status {
						t.Fatal("5xx must retain its server error type and status")
					}
				} else {
					var clientErr *sdkerrors.ClientError
					if !errors.As(err, &clientErr) {
						t.Fatal("4xx must retain its client error type")
					}
				}
				if strings.Contains(err.Error()+strings.Join(log.entries, "\n"), secret) {
					t.Error("response body or description escaped into errors/logs")
				}
			})
		}
	}
}

func TestParsePamError_FallsBackWithoutUsableCode(t *testing.T) {
	for _, body := range []string{"", "not JSON", "{", "{}", "null", `{"error":"","code":""}`, `{"message":"synthetic-secret"}`, `{"error":123}`} {
		code, message := parsePamError([]byte(body), 502)
		if code != constants.PamApiError || message != "PAM API returned status 502" {
			t.Errorf("expected generic code and status without a usable error code, got %q %q", code, message)
		}
	}
}

func TestParsePamError_UsesCodeFieldsOnly(t *testing.T) {
	for _, tc := range []struct {
		body string
		code string
	}{
		{`{"error":"oauth_error","code":"vendor_error","error_description":{"detail":"synthetic-secret"}}`, "oauth_error"},
		{`{"error":"","code":"vendor_error","message":["synthetic-secret"]}`, "vendor_error"},
	} {
		code, message := parsePamError([]byte(tc.body), 400)
		if code != tc.code || message != "PAM API returned status 400" {
			t.Errorf("expected protocol code %q and local status text, got %q %q", tc.code, code, message)
		}
	}
}

func TestRefreshCredential_UsesEarliestExpiration(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	useFakeClock(t, now)
	for _, tc := range []struct {
		name   string
		parent interface{}
		token  interface{}
		want   time.Time
		code   string
	}{
		{name: "parent earlier", parent: now.Add(time.Hour).Unix(), token: now.Add(2 * time.Hour).Format(time.RFC3339), want: now.Add(time.Hour)},
		{name: "token earlier", parent: now.Add(2 * time.Hour).Unix(), token: now.Add(time.Hour).Format(time.RFC3339), want: now.Add(time.Hour)},
		{name: "parent only", parent: now.Add(time.Hour).Unix(), want: now.Add(time.Hour)},
		{name: "token only", token: now.Add(time.Hour).Format(time.RFC3339), want: now.Add(time.Hour)},
		{name: "missing both", code: constants.ParseError},
		{name: "parent expired", parent: now.Add(-time.Second).Unix(), token: now.Add(time.Hour).Format(time.RFC3339), code: constants.ExpiredPamCredential},
		{name: "parent equality", parent: now.Unix(), token: now.Add(time.Hour).Format(time.RFC3339), code: constants.ExpiredPamCredential},
		{name: "zero-time parent", parent: int64(-62135596800), token: now.Add(time.Hour).Format(time.RFC3339), code: constants.ExpiredPamCredential},
		{name: "token expired", parent: now.Add(time.Hour).Unix(), token: now.Add(-time.Second).Format(time.RFC3339), code: constants.ExpiredPamCredential},
		{name: "invalid parent string", parent: "synthetic-secret", token: now.Add(time.Hour).Format(time.RFC3339), code: constants.ParseError},
		{name: "fractional parent", parent: float64(now.Unix()) + 0.5, token: now.Add(time.Hour).Format(time.RFC3339), code: constants.ParseError},
		{name: "parent out of range", parent: 1e20, code: constants.ParseError},
		{name: "invalid token", parent: now.Add(time.Hour).Unix(), token: "synthetic-secret", code: constants.ParseError},
		{name: "non-string token", parent: now.Add(time.Hour).Unix(), token: true, code: constants.ParseError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := map[string]interface{}{"accessKeyId": "synthetic-id", "accessKeySecret": "synthetic-secret", "securityToken": "synthetic-sts"}
			parent := map[string]interface{}{"alibabaCloudStsToken": token}
			if tc.parent != nil {
				parent["accessCredentialExpiresAt"] = tc.parent
			}
			if tc.token != nil {
				token["expiration"] = tc.token
			}
			body, err := json.Marshal(map[string]interface{}{"cloudAccountRoleAccessCredential": parent})
			if err != nil {
				t.Fatal(err)
			}
			p := newProviderWithFake(t, &fakeHttpClient{resp: &sdkdomain.HttpResponse{StatusCode: 200, Body: body}}, &fakeOidcTokenProvider{token: "synthetic-token"})
			result, err := p.refreshCredential(context.Background())
			if tc.code != "" {
				var credentialErr *sdkerrors.CredentialError
				if !errors.As(err, &credentialErr) || credentialErr.Code != tc.code || result != nil {
					t.Fatalf("expected %s without credentials, got %v", tc.code, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !result.ExpiresAt.Equal(tc.want) || !result.Value.Expiration.Equal(tc.want) {
				t.Fatal("cache and credential must use the earliest deadline")
			}
			lifetime := tc.want.Sub(now)
			if !result.PrefetchTime.Equal(tc.want.Add(-lifetime/3)) || !result.StaleTime.Equal(tc.want.Add(-lifetime/5)) {
				t.Fatal("refresh thresholds must use the earliest deadline")
			}
		})
	}
}

func TestFailureMode_RefreshFailureAndHardExpiry(t *testing.T) {
	for _, mode := range []enums.FailureMode{"", enums.FailureModeLenient, enums.FailureModeStrict} {
		t.Run(string(mode), func(t *testing.T) {
			now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
			clock := useFakeClock(t, now)
			http := &fakeHttpClient{resp: &sdkdomain.HttpResponse{StatusCode: 200, Body: pamSuccessBody(now.Add(100 * time.Second).Format(time.RFC3339))}}
			opts := []CredentialsProviderOption{WithOidcTokenProvider(&fakeOidcTokenProvider{token: "synthetic-token"}), WithDeveloperApiEndpoint("https://pam.example.com"), WithIdaasInstanceId("instance"), WithRoleArn("role"), withHttpClient(http)}
			if mode != "" {
				opts = append(opts, WithFailureMode(mode))
			}
			p, err := NewIDaaSPamAlibabaCloudCredentialsProvider(opts...)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = p.Close() })
			if _, err := p.GetStsCredential(); err != nil {
				t.Fatal(err)
			}
			http.err = errors.New("PAM unavailable")
			clock.advance(85 * time.Second)
			value, err := p.GetStsCredential()
			if mode == enums.FailureModeStrict {
				if err == nil || value != nil {
					t.Fatal("STRICT must propagate refresh failure")
				}
			} else if err != nil || value == nil {
				t.Fatal("LENIENT must retain an unexpired credential")
			}
			clock.advance(15 * time.Second)
			if value, err := p.GetStsCredential(); err == nil || value != nil {
				t.Fatal("no mode may deliver credentials at the hard deadline")
			}
		})
	}
}

func TestFailureMode_RejectsInvalidConfiguration(t *testing.T) {
	for _, mode := range []enums.FailureMode{"", "synthetic-secret"} {
		_, err := NewIDaaSPamAlibabaCloudCredentialsProvider(WithFailureMode(mode))
		var configErr *sdkerrors.ConfigError
		if !errors.As(err, &configErr) || configErr.Code != constants.InvalidParameter {
			t.Fatal("invalid failure mode must fail during construction")
		}
		if strings.Contains(err.Error(), "synthetic-secret") {
			t.Fatal("configuration error exposes its input")
		}
	}
}

func TestGetStsCredential_ReturnsIndependentSnapshot(t *testing.T) {
	expiration := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	p := newProviderWithFake(t, &fakeHttpClient{resp: &sdkdomain.HttpResponse{StatusCode: 200, Body: pamSuccessBody(expiration)}}, &fakeOidcTokenProvider{token: "synthetic-token"})
	first, err := p.GetStsCredential()
	if err != nil {
		t.Fatal(err)
	}
	first.AccessKeyId = "caller-mutated"
	first.Expiration = time.Time{}
	second, err := p.GetStsCredential()
	if err != nil {
		t.Fatalf("caller mutation corrupted the cached credential: %v", err)
	}
	if first == second || second.AccessKeyId != "AKID123" || second.Expiration.IsZero() {
		t.Fatal("credential snapshots share mutable cache state")
	}
}

func TestPamUnsafeHeaderKeepsValidBodyID(t *testing.T) {
	response := &sdkdomain.HttpResponse{StatusCode: 403, Body: []byte(`{"request_id":"reqpre_body","error":"bad code"}`), Headers: map[string][]string{"X-IDaaS-Request-ID": {"opaque value"}}}
	p := newProviderWithFake(t, &fakeHttpClient{resp: response}, &fakeOidcTokenProvider{token: "test-token"})
	_, err := p.GetStsCredential()
	if sdkerrors.RequestIdOf(err) != "reqpre_body" || !sdkerrors.HasCode(err, "403") {
		t.Fatalf("错误元数据过滤或请求 ID 回退异常：%v", err)
	}
}
