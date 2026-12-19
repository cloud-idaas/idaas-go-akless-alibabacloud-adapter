package credentialprovider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	sdkconstants "github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

func newCacheContractProvider(t *testing.T, mode enums.FailureMode, opts ...CredentialsProviderOption) *IDaaSPamAlibabaCloudCredentialsProvider {
	t.Helper()
	options := []CredentialsProviderOption{
		WithOidcTokenProvider(&fakeOidcTokenProvider{token: "synthetic-token"}),
		WithDeveloperApiEndpoint("https://pam.example.com"),
		WithIdaasInstanceId("instance"), WithRoleArn("role"),
	}
	if mode != "" {
		options = append(options, WithFailureMode(mode))
	}
	p, err := NewIDaaSPamAlibabaCloudCredentialsProvider(append(options, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func assertCacheContractPamError(t *testing.T, err error, status int, code string) {
	t.Helper()
	mapped, ok := sdkerrors.AsIDaaSError(err)
	if !ok || mapped.ErrorCode() != code || mapped.ErrorMessage() != fmt.Sprintf("PAM API returned status %d", status) {
		t.Fatalf("expected sanitized PAM error %s, got %T: %v", code, err, err)
	}
	if status >= 500 {
		var serverErr *sdkerrors.ServerError
		if !errors.As(err, &serverErr) || serverErr.StatusCode != status {
			t.Fatal("server error type and HTTP status must survive refresh failure")
		}
	} else {
		var clientErr *sdkerrors.ClientError
		if !errors.As(err, &clientErr) {
			t.Fatal("client error type must survive refresh failure")
		}
	}
	if errors.Unwrap(err) != nil {
		t.Fatal("PAM errors must not expose an external cause")
	}
}

func TestCacheContract_PreservesPamErrorsWithoutValidCredentials(t *testing.T) {
	const secret = "synthetic-response-secret"
	for _, mode := range []enums.FailureMode{"", enums.FailureModeLenient, enums.FailureModeStrict} {
		for _, response := range []struct {
			status int
			code   string
		}{{403, "authorization_rule_disallowed"}, {500, "internal_error"}} {
			t.Run(fmt.Sprintf("%s/%d", mode, response.status), func(t *testing.T) {
				now := time.Now().UTC().Truncate(time.Second)
				clock := useFakeClock(t, now)
				failure := domainResponse(response.status, []byte(fmt.Sprintf(`{"error":%q,"error_description":%q}`, response.code, secret)))
				cold := newCacheContractProvider(t, mode, withHttpClient(&fakeHttpClient{resp: failure}))
				log := &credentialSafetyLogger{}
				cold.logger = log
				value, err := cold.GetStsCredential()
				if value != nil {
					t.Fatal("cold refresh failure must not return credentials")
				}
				assertCacheContractPamError(t, err, response.status, response.code)

				http := &fakeHttpClient{resp: domainResponse(200, pamSuccessBody(now.Add(100*time.Second).Format(time.RFC3339)))}
				p := newCacheContractProvider(t, mode, withHttpClient(http))
				p.logger = log
				if _, err := p.GetStsCredential(); err != nil {
					t.Fatal(err)
				}
				http.resp = failure
				clock.advance(85 * time.Second)
				value, err = p.GetStsCredential()
				if mode == enums.FailureModeStrict {
					if value != nil {
						t.Fatal("STRICT must not fall back after an awaited refresh failure")
					}
					assertCacheContractPamError(t, err, response.status, response.code)
				} else {
					if err != nil || value == nil || !value.Expiration.After(clock.Now()) {
						t.Fatal("LENIENT must return the still-valid cached credential")
					}
					if _, err := p.GetStsCredential(); err != nil || http.calls != 2 {
						t.Fatal("LENIENT must reuse valid credentials during refresh backoff")
					}
				}
				clock.advance(15 * time.Second)
				value, err = p.GetStsCredential()
				if value != nil {
					t.Fatal("no mode may return credentials at the hard expiration boundary")
				}
				assertCacheContractPamError(t, err, response.status, response.code)
				if http.calls != 3 {
					t.Fatalf("expected one immediate rescue, got %d requests", http.calls)
				}
				value, err = p.GetStsCredential()
				if value != nil || !errors.Is(err, cache.ErrRefreshInBackoff) || !sdkerrors.HasCode(err, response.code) {
					t.Fatalf("expected cooldown with preserved PAM classification, got %v", err)
				}
				if http.calls != 3 {
					t.Fatalf("repeated read bypassed rescue cooldown, got %d requests", http.calls)
				}
				if strings.Contains(strings.Join(log.entries, "\n"), secret) {
					t.Fatal("refresh diagnostics expose the response description")
				}
			})
		}
	}
}

func assertCacheContractCancellation(t *testing.T, err, sentinel error) {
	t.Helper()
	var cacheErr *sdkerrors.CacheError
	if !errors.As(err, &cacheErr) || cacheErr.Code != sdkconstants.ClientRequestCanceled || !errors.Is(err, sentinel) {
		t.Fatalf("expected CacheError[%s] wrapping %v, got %T: %v", sdkconstants.ClientRequestCanceled, sentinel, err, err)
	}
	if errors.Unwrap(err) != sentinel {
		t.Fatal("cancellation must retain only the context sentinel as its cause")
	}
}

func TestCacheContract_PreCanceledAcrossModesAndCacheStates(t *testing.T) {
	for _, mode := range []enums.FailureMode{"", enums.FailureModeLenient, enums.FailureModeStrict} {
		for _, state := range []string{"cold", "fresh", "expired"} {
			for _, deadline := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/deadline=%t", mode, state, deadline), func(t *testing.T) {
					now := time.Now().UTC().Truncate(time.Second)
					clock := useFakeClock(t, now)
					http := &fakeHttpClient{resp: domainResponse(200, pamSuccessBody(now.Add(100*time.Second).Format(time.RFC3339)))}
					p := newCacheContractProvider(t, mode, withHttpClient(http))
					if state != "cold" {
						if _, err := p.GetStsCredential(); err != nil {
							t.Fatal(err)
						}
					}
					if state == "expired" {
						clock.advance(100 * time.Second)
					}
					calls := http.calls
					var ctx context.Context
					var cancel context.CancelFunc
					if deadline {
						ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
					} else {
						ctx, cancel = context.WithCancel(context.Background())
						cancel()
					}
					defer cancel()
					value, err := p.GetStsCredentialWithContext(ctx)
					if value != nil {
						t.Fatal("canceled requests must not return credentials")
					}
					assertCacheContractCancellation(t, err, ctx.Err())
					if http.calls != calls {
						t.Fatal("pre-canceled requests must not start a refresh")
					}
				})
			}
		}
	}
}

func TestCacheContract_CancellationPreservesSharedRefresh(t *testing.T) {
	for _, mode := range []enums.FailureMode{"", enums.FailureModeLenient, enums.FailureModeStrict} {
		t.Run(string(mode), func(t *testing.T) {
			entered, release := make(chan struct{}, 1), make(chan struct{})
			releaseRefresh := sync.OnceFunc(func() { close(release) })
			var calls atomic.Int32
			body := pamSuccessBody(time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				entered <- struct{}{}
				<-release
				_, _ = w.Write(body)
			}))
			t.Cleanup(server.Close)
			t.Cleanup(releaseRefresh)
			p := newCacheContractProvider(t, mode, WithDeveloperApiEndpoint(server.URL))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := p.GetStsCredentialWithContext(ctx)
				done <- err
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("shared refresh did not start")
			}
			cancel()
			select {
			case err := <-done:
				assertCacheContractCancellation(t, err, context.Canceled)
			case <-time.After(time.Second):
				t.Fatal("caller cancellation did not stop waiting")
			}
			releaseRefresh()
			value, err := p.GetStsCredential()
			if err != nil || value == nil || calls.Load() != 1 {
				t.Fatal("caller cancellation must leave the shared refresh available to subsequent callers")
			}
		})
	}
}
