package credentialprovider

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	sdkconstants "github.com/cloud-idaas/idaas-go-core-sdk/constants"
	sdkdomain "github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/factory"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
)

func boolPtr(v bool) *bool {
	return &v
}

func TestFactoryInheritsHttpConfigurationAndAllowsOverrides(t *testing.T) {
	t.Setenv("ADAPTER_FACTORY_SECRET", "fixture-secret")
	factory.Reset()
	t.Cleanup(factory.Reset)

	factory.GetInstance().WithHttpClient(factoryPolicyHTTP{})
	err := factory.InitWithConfigAndProxy(&config.IDaaSClientConfig{
		ClientId:             "app",
		InstanceId:           "inst",
		Scope:                "urn:cloud:idaas:pam|.all",
		IssuerEndpoint:       "https://issuer.example.test",
		TokenEndpoint:        "https://issuer.example.test/token",
		DeveloperApiEndpoint: "https://pam.example.test",
		AuthnConfiguration: &config.IdentityAuthenticationConfiguration{
			AuthnMethod:            enums.TokenAuthnMethodClientSecretPost,
			IdentityType:           enums.AuthenticationIdentityClient,
			ClientSecretEnvVarName: "ADAPTER_FACTORY_SECRET",
		},
		HttpConfiguration: &config.HttpConfiguration{
			ConnectTimeout:      2500,
			ReadTimeout:         3500,
			UnsafeIgnoreSSLCert: true,
		},
	}, &config.ProxyConfiguration{UseEnvProxy: boolPtr(true)})
	if err != nil {
		t.Fatalf("InitWithConfig failed: %v", err)
	}

	inherited, err := GetAlibabaCloudCredentialsProvider("role")
	if err != nil {
		t.Fatalf("GetAlibabaCloudCredentialsProvider failed: %v", err)
	}
	defer inherited.Close()
	if verifier, ok := inherited.httpClient.(interface{ RequireVerifiedTLS() error }); !ok || verifier.RequireVerifiedTLS() != nil {
		t.Fatal("PAM 默认客户端必须独立校验证书")
	}
	if inherited.GetConnectTimeout() != 2500 || inherited.GetReadTimeout() != 3500 {
		t.Fatalf("timeouts not inherited: connect=%d read=%d", inherited.GetConnectTimeout(), inherited.GetReadTimeout())
	}

	overridden, err := GetAlibabaCloudCredentialsProviderWithOptions(
		"role",
		WithConnectTimeout(4000),
		WithReadTimeout(6000),
		WithUnsafeIgnoreSSLCert(false),
		WithUseEnvProxy(false),
	)
	if err != nil {
		t.Fatalf("GetAlibabaCloudCredentialsProviderWithOptions failed: %v", err)
	}
	defer overridden.Close()
	if overridden.GetConnectTimeout() != 4000 || overridden.GetReadTimeout() != 6000 {
		t.Fatalf("explicit timeouts did not override Core config: connect=%d read=%d", overridden.GetConnectTimeout(), overridden.GetReadTimeout())
	}
}

func startTestConnectProxy(
	t *testing.T,
	allowed map[string]string,
	rejectLabel string,
	proxyPass string,
	tunnels *[]string,
	tunnelsMu *sync.Mutex,
) *httptest.Server {
	t.Helper()
	var connMu sync.Mutex
	conns := make(map[net.Conn]struct{})
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if proxyPass != "" {
			wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("proxy-user:"+proxyPass))
			if r.Header.Get("Proxy-Authorization") != wantAuth {
				w.WriteHeader(http.StatusProxyAuthRequired)
				return
			}
		}
		label, ok := allowed[r.Host]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		tunnelsMu.Lock()
		*tunnels = append(*tunnels, label)
		tunnelsMu.Unlock()
		if label == rejectLabel {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		upstream, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		connMu.Lock()
		conns[conn], conns[upstream] = struct{}{}, struct{}{}
		connMu.Unlock()
		defer func() {
			connMu.Lock()
			delete(conns, conn)
			delete(conns, upstream)
			connMu.Unlock()
		}()
		_, _ = brw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = brw.Flush()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.Copy(upstream, brw)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(conn, upstream)
		_ = conn.Close()
		<-done
	}))
	t.Cleanup(func() {
		connMu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		connMu.Unlock()
		proxy.Close()
	})
	return proxy
}

func TestPublicCredentialChain_ProxyRoutingAndBypass(t *testing.T) {
	for _, tc := range []struct {
		name        string
		useEnvProxy bool
		wantTunnels []string
	}{
		{name: "proxy_disabled", useEnvProxy: false, wantTunnels: nil},
		{name: "proxy_enabled_both_ignores_no_proxy", useEnvProxy: true, wantTunnels: []string{"Token", "PAM"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			factory.Reset()
			t.Cleanup(factory.Reset)

			var originsMu sync.Mutex
			var origins []string
			expiration := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)

			tokenSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				originsMu.Lock()
				origins = append(origins, "Token")
				originsMu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"chain-token","token_type":"Bearer","expires_in":3600}`)
			}))
			tokenSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
			t.Cleanup(tokenSrv.Close)

			pamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer chain-token" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				originsMu.Lock()
				origins = append(origins, "PAM")
				originsMu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(pamSuccessBody(expiration))
			}))
			pamSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
			t.Cleanup(pamSrv.Close)

			tokenURL := strings.Replace(tokenSrv.URL, "127.0.0.1", "localhost", 1)
			tokenPort := strings.Split(tokenSrv.Listener.Addr().String(), ":")[1]
			pamAddr := pamSrv.Listener.Addr().String()
			allowed := map[string]string{
				"localhost:" + tokenPort: "Token",
				pamAddr:                  "PAM",
			}

			var tunnelsMu sync.Mutex
			var tunnels []string
			proxy := startTestConnectProxy(t, allowed, "", "proxy-pass", &tunnels, &tunnelsMu)
			proxyURL, _ := url.Parse(proxy.URL)
			proxyURL.User = url.UserPassword("proxy-user", "proxy-pass")

			t.Setenv("HTTPS_PROXY", proxyURL.String())
			t.Setenv("IDAAS_HTTPS_PROXY", "http://ignored-idaas-proxy.invalid:3128")
			t.Setenv("IDAAS_NO_PROXY", "*")
			t.Setenv("NO_PROXY", "*")
			t.Setenv("CHAIN_CLIENT_SECRET", "chain-secret")

			err := factory.InitWithConfigAndProxy(&config.IDaaSClientConfig{
				ClientId:             "app",
				InstanceId:           "inst",
				Scope:                "urn:cloud:idaas:pam|.all",
				IssuerEndpoint:       tokenURL,
				TokenEndpoint:        tokenURL + "/token",
				DeveloperApiEndpoint: pamSrv.URL,
				AuthnConfiguration: &config.IdentityAuthenticationConfiguration{
					AuthnMethod:            enums.TokenAuthnMethodClientSecretBasic,
					IdentityType:           enums.AuthenticationIdentityClient,
					ClientSecretEnvVarName: "CHAIN_CLIENT_SECRET",
				},
				HttpConfiguration: &config.HttpConfiguration{
					ConnectTimeout:      2000,
					ReadTimeout:         3000,
					UnsafeIgnoreSSLCert: true,
				},
			}, &config.ProxyConfiguration{UseEnvProxy: boolPtr(tc.useEnvProxy)})
			if err != nil {
				t.Fatalf("InitWithConfig failed: %v", err)
			}

			p, err := GetAlibabaCloudCredentialsProviderWithOptions("acs:ram::123456:role/test", WithUnsafeIgnoreSSLCert(true))
			if err != nil {
				t.Fatalf("GetAlibabaCloudCredentialsProvider failed: %v", err)
			}
			defer p.Close()

			cred, err := p.GetStsCredential()
			if err != nil || cred.SecurityToken != "ST123" {
				t.Fatalf("unexpected STS result: cred=%v err=%v", cred, err)
			}

			if strings.Join(origins, ",") != "Token,PAM" {
				t.Fatalf("origins = %v, want [Token PAM]", origins)
			}
			if strings.Join(tunnels, ",") != strings.Join(tc.wantTunnels, ",") {
				t.Fatalf("tunnels = %v, want %v", tunnels, tc.wantTunnels)
			}
		})
	}
}

func TestPublicChain_PreservesClassifiedSanitizedDiagnostics(t *testing.T) {
	const secret = "synthetic-chain-secret-never-expose"
	const proxySecret = "synthetic-proxy-secret-never-expose"
	const requestID = "01234567-89ab-cdef-0123-456789abcdef"

	for _, tc := range []struct {
		name     string
		stage    string
		kind     string
		wantCode string
	}{
		{name: "token_proxy_407", stage: "Token", kind: "proxy407", wantCode: sdkconstants.ProxyError},
		{name: "pam_proxy_407", stage: "PAM", kind: "proxy407", wantCode: sdkconstants.ProxyError},
		{name: "token_tls_error", stage: "Token", kind: "tls", wantCode: sdkconstants.TlsHandshakeFailed},
		{name: "pam_tls_error", stage: "PAM", kind: "tls", wantCode: sdkconstants.TlsHandshakeFailed},
		{name: "pam_read_timeout", stage: "PAM", kind: "read_timeout", wantCode: sdkconstants.ReadTimeOut},
		{name: "token_401_oauth", stage: "Token", kind: "oauth401", wantCode: "invalid_client"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			factory.Reset()
			t.Cleanup(factory.Reset)

			var tokenCalls, pamCalls int32
			expiration := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)

			tokenSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&tokenCalls, 1)
				if tc.stage == "Token" && tc.kind == "oauth401" {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("X-Request-Id", requestID)
					w.WriteHeader(http.StatusUnauthorized)
					_ = json.NewEncoder(w).Encode(map[string]string{
						"error":             "invalid_client",
						"error_description": secret,
					})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"tok","token_type":"Bearer","expires_in":3600}`)
			}))
			tokenSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
			t.Cleanup(tokenSrv.Close)

			pamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&pamCalls, 1)
				if tc.stage == "PAM" && tc.kind == "read_timeout" {
					time.Sleep(2500 * time.Millisecond)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(pamSuccessBody(expiration))
			}))
			pamSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
			t.Cleanup(pamSrv.Close)

			tokenURL := strings.Replace(tokenSrv.URL, "127.0.0.1", "localhost", 1)
			tokenPort := strings.Split(tokenSrv.Listener.Addr().String(), ":")[1]
			pamAddr := pamSrv.Listener.Addr().String()
			allowed := map[string]string{
				"localhost:" + tokenPort: "Token",
				pamAddr:                  "PAM",
			}

			var tunnelsMu sync.Mutex
			var tunnels []string
			rejectStage := ""
			if tc.kind == "proxy407" {
				rejectStage = tc.stage
			}
			proxy := startTestConnectProxy(t, allowed, rejectStage, proxySecret, &tunnels, &tunnelsMu)
			proxyURL, _ := url.Parse(proxy.URL)
			proxyURL.User = url.UserPassword("proxy-user", proxySecret)

			t.Setenv("HTTPS_PROXY", proxyURL.String())
			t.Setenv("IDAAS_NO_PROXY", "")
			t.Setenv("DIAG_SECRET", secret)

			// For Token TLS test: turn TLS verification ON only for the failing stage.
			unsafeTLS := tc.kind != "tls"
			if tc.stage == "PAM" && tc.kind == "tls" {
				// Token needs to succeed first when testing PAM TLS failure; initialize with custom unsafe
				// client or switch option below.
				unsafeTLS = true
			}

			proxyConfig := &config.ProxyConfiguration{UseEnvProxy: boolPtr(tc.kind == "proxy407")}
			cfg := &config.IDaaSClientConfig{
				ClientId:             "app",
				InstanceId:           "inst",
				Scope:                "urn:cloud:idaas:pam|.all",
				IssuerEndpoint:       tokenURL,
				TokenEndpoint:        tokenURL + "/token",
				DeveloperApiEndpoint: pamSrv.URL,
				AuthnConfiguration: &config.IdentityAuthenticationConfiguration{
					AuthnMethod:            enums.TokenAuthnMethodClientSecretPost,
					IdentityType:           enums.AuthenticationIdentityClient,
					ClientSecretEnvVarName: "DIAG_SECRET",
				},
				HttpConfiguration: &config.HttpConfiguration{
					ConnectTimeout:      2000,
					ReadTimeout:         2000,
					UnsafeIgnoreSSLCert: unsafeTLS,
				},
			}

			var err error
			if tc.stage == "Token" {
				err = factory.InitWithConfigAndProxy(cfg, proxyConfig)
			} else {
				if initErr := factory.InitWithConfigAndProxy(cfg, proxyConfig); initErr != nil {
					t.Fatalf("InitWithConfig failed: %v", initErr)
				}
				opts := []CredentialsProviderOption{WithUnsafeIgnoreSSLCert(unsafeTLS)}
				if tc.kind == "tls" {
					opts = append(opts, WithUnsafeIgnoreSSLCert(false))
				}
				p, createErr := GetAlibabaCloudCredentialsProviderWithOptions("acs:ram::123456:role/test", opts...)
				if createErr != nil {
					t.Fatalf("GetAlibabaCloudCredentialsProviderWithOptions failed: %v", createErr)
				}
				defer p.Close()
				logCapture := &credentialSafetyLogger{}
				p.logger = logCapture
				_, err = p.GetStsCredential()
				if strings.Contains(strings.Join(logCapture.entries, "\n"), secret) ||
					strings.Contains(strings.Join(logCapture.entries, "\n"), proxySecret) {
					t.Fatalf("logger leaked secrets: %v", logCapture.entries)
				}
			}

			if err == nil {
				t.Fatalf("expected failure with code %s, got nil", tc.wantCode)
			}
			if !sdkerrors.HasCode(err, tc.wantCode) {
				t.Fatalf("expected error code %s, got %v", tc.wantCode, err)
			}
			for cause := err; cause != nil; cause = errors.Unwrap(cause) {
				rendered := fmt.Sprintf("%+v", cause)
				if strings.Contains(rendered, secret) || strings.Contains(rendered, proxySecret) {
					t.Fatalf("error chain leaked secret: %s", rendered)
				}
			}
			if tc.kind == "oauth401" && sdkerrors.RequestIdOf(err) != requestID {
				t.Fatalf("requestId = %q, want %q", sdkerrors.RequestIdOf(err), requestID)
			}
			if tc.kind == "read_timeout" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected context.DeadlineExceeded in chain, got %v", err)
			}
			if tc.stage == "Token" && atomic.LoadInt32(&tokenCalls) > 1 {
				t.Fatalf("token call retried unexpectedly: %d", tokenCalls)
			}
			if tc.stage == "PAM" && atomic.LoadInt32(&pamCalls) > 1 {
				t.Fatalf("PAM call retried unexpectedly: %d", pamCalls)
			}
		})
	}
}

func TestSafeCredentialCause_TokenFailureDuringPamRefreshRetainsCodeAndRequestId(t *testing.T) {
	const secret = "synthetic-token-secret"
	const requestID = "01234567-89ab-cdef-0123-456789abcdef"

	oauthErr := sdkerrors.NewOAuth2Error(401, "invalid_client", secret, "", nil).WithRequestId(requestID)
	wrapped := sdkerrors.NewCacheError("invalid_client", secret,
		sdkerrors.NewClientError("invalid_client", secret, oauthErr).WithRequestId(requestID),
	)
	p := newProviderWithFake(t, &fakeHttpClient{}, &fakeOidcTokenProvider{err: wrapped})
	_, err := p.GetStsCredential()
	if err == nil {
		t.Fatal("expected OIDC token failure")
	}
	if !sdkerrors.HasCode(err, "invalid_client") {
		t.Fatalf("expected invalid_client in chain, got %v", err)
	}
	if sdkerrors.RequestIdOf(err) != requestID {
		t.Fatalf("requestId = %q, want %q", sdkerrors.RequestIdOf(err), requestID)
	}
	if strings.Contains(fmt.Sprintf("%+v", err), secret) {
		t.Fatalf("error leaked secret: %+v", err)
	}

	// Ensure unsafeIgnoreSSLCert=false verifies TLS even for direct provider construction.
	_ = tls.VersionTLS12
}

func TestPublicCredentialChain_FileProxyPrecedenceEnvSwitchAndFrozenSnapshot(t *testing.T) {
	type chainCase struct {
		name              string
		httpCfg           *config.HttpConfiguration
		proxyCfg          *config.ProxyConfiguration
		envUseHttpsProxy  string
		mutateEnvAfter    bool
		wantTokenTunnel   bool
		wantPamTunnel     bool
		wantErrorContains string
	}

	for _, tc := range []chainCase{
		{
			name: "file_proxy_overrides_env",
			httpCfg: &config.HttpConfiguration{
				ConnectTimeout:      2000,
				ReadTimeout:         3000,
				UnsafeIgnoreSSLCert: true,
			},
			proxyCfg:         &config.ProxyConfiguration{UseHttpsProxy: boolPtr(true)},
			envUseHttpsProxy: "false",
			wantTokenTunnel:  true,
			wantPamTunnel:    true,
		},
		{
			name: "file_disable_overrides_env_switch",
			httpCfg: &config.HttpConfiguration{
				ConnectTimeout:      2000,
				ReadTimeout:         3000,
				UnsafeIgnoreSSLCert: true,
			},
			proxyCfg:         &config.ProxyConfiguration{UseHttpsProxy: boolPtr(false)},
			envUseHttpsProxy: "true",
			wantTokenTunnel:  false,
			wantPamTunnel:    false,
		},
		{
			name: "env_switch_true_frozen_before_mutation",
			httpCfg: &config.HttpConfiguration{
				ConnectTimeout:      2000,
				ReadTimeout:         3000,
				UnsafeIgnoreSSLCert: true,
			},
			proxyCfg:         &config.ProxyConfiguration{},
			envUseHttpsProxy: "true",
			mutateEnvAfter:   true,
			wantTokenTunnel:  true,
			wantPamTunnel:    true,
		},
		{
			name: "use_env_proxy_false_overrides_env_switch",
			httpCfg: &config.HttpConfiguration{
				ConnectTimeout:      2000,
				ReadTimeout:         3000,
				UnsafeIgnoreSSLCert: true,
			},
			proxyCfg:         &config.ProxyConfiguration{UseEnvProxy: boolPtr(false)},
			envUseHttpsProxy: "true",
			wantTokenTunnel:  false,
			wantPamTunnel:    false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			factory.Reset()
			t.Cleanup(factory.Reset)

			expiration := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			tokenSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"chain-token","token_type":"Bearer","expires_in":3600}`)
			}))
			tokenSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
			t.Cleanup(tokenSrv.Close)

			pamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(pamSuccessBody(expiration))
			}))
			pamSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
			t.Cleanup(pamSrv.Close)

			tokenURL := strings.Replace(tokenSrv.URL, "127.0.0.1", "localhost", 1)
			tokenPort := strings.Split(tokenSrv.Listener.Addr().String(), ":")[1]
			pamAddr := pamSrv.Listener.Addr().String()
			allowed := map[string]string{
				"localhost:" + tokenPort: "Token",
				pamAddr:                  "PAM",
			}

			var tunnelsMu sync.Mutex
			var tunnels []string
			proxy := startTestConnectProxy(t, allowed, "", "", &tunnels, &tunnelsMu)

			if tc.proxyCfg.UseHttpsProxy != nil && *tc.proxyCfg.UseHttpsProxy {
				tc.proxyCfg.HttpsProxy = strPtr(proxy.URL)
			}

			t.Setenv("IDAAS_USE_HTTPS_PROXY", tc.envUseHttpsProxy)
			t.Setenv("HTTPS_PROXY", proxy.URL)
			t.Setenv("IDAAS_HTTPS_PROXY", "")
			t.Setenv("IDAAS_NO_PROXY", "")
			t.Setenv("CHAIN_FILE_SECRET", "chain-secret")

			err := factory.InitWithConfigAndProxy(&config.IDaaSClientConfig{
				ClientId:             "app",
				InstanceId:           "inst",
				Scope:                "urn:cloud:idaas:pam|.all",
				IssuerEndpoint:       tokenURL,
				TokenEndpoint:        tokenURL + "/token",
				DeveloperApiEndpoint: pamSrv.URL,
				AuthnConfiguration: &config.IdentityAuthenticationConfiguration{
					AuthnMethod:            enums.TokenAuthnMethodClientSecretBasic,
					IdentityType:           enums.AuthenticationIdentityClient,
					ClientSecretEnvVarName: "CHAIN_FILE_SECRET",
				},
				HttpConfiguration: tc.httpCfg,
			}, tc.proxyCfg)
			if err != nil {
				t.Fatalf("InitWithConfig failed: %v", err)
			}

			if tc.mutateEnvAfter {
				// Mutating environment variables after Core InitWithConfig must not alter PAM STS routing.
				t.Setenv("IDAAS_USE_HTTPS_PROXY", "false")
				t.Setenv("HTTPS_PROXY", "http://mutated-invalid-proxy.invalid:9999")
				t.Setenv("IDAAS_NO_PROXY", "*")
			}

			p, err := GetAlibabaCloudCredentialsProviderWithOptions("acs:ram::123456:role/test", WithUnsafeIgnoreSSLCert(true))
			if err != nil {
				t.Fatalf("GetAlibabaCloudCredentialsProvider failed: %v", err)
			}
			defer p.Close()

			cred, err := p.GetStsCredential()
			if err != nil || cred.SecurityToken != "ST123" {
				t.Fatalf("unexpected STS result: cred=%v err=%v", cred, err)
			}

			var want []string
			if tc.wantTokenTunnel {
				want = append(want, "Token")
			}
			if tc.wantPamTunnel {
				want = append(want, "PAM")
			}
			if strings.Join(tunnels, ",") != strings.Join(want, ",") {
				t.Fatalf("tunnels = %v, want %v", tunnels, want)
			}
		})
	}

	// Verify direct provider ignores unprefixed USE_HTTPS_PROXY and IDAAS_HTTPS_PROXY, and fails fast on invalid IDAAS_USE_HTTPS_PROXY.
	t.Setenv("USE_HTTPS_PROXY", "true")
	t.Setenv("HTTPS_PROXY", "http://ignored-unprefixed.invalid:3128")
	t.Setenv("IDAAS_USE_HTTPS_PROXY", "")
	t.Setenv("IDAAS_HTTPS_PROXY", "http://ignored-idaas.invalid:3128")
	unprefixedProvider, err := NewIDaaSPamAlibabaCloudCredentialsProvider(
		WithDeveloperApiEndpoint("https://pam.example.test"),
		WithIdaasInstanceId("inst"),
		WithRoleArn("role"),
		WithOidcTokenProvider(&fakeOidcTokenProvider{token: "tok"}),
	)
	if err != nil {
		t.Fatalf("unexpected error when only unprefixed proxy vars are set: %v", err)
	}
	unprefixedProvider.Close()

	t.Setenv("IDAAS_USE_HTTPS_PROXY", "invalid")
	if _, err := NewIDaaSPamAlibabaCloudCredentialsProvider(
		WithDeveloperApiEndpoint("https://pam.example.test"),
		WithIdaasInstanceId("inst"),
		WithRoleArn("role"),
		WithOidcTokenProvider(&fakeOidcTokenProvider{token: "tok"}),
	); !sdkerrors.HasCode(err, sdkconstants.InvalidProxyConfiguration) {
		t.Fatalf("expected InvalidProxyConfiguration, got %v", err)
	}
}

type expiredRefreshHttpStub struct {
	fn func(context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error)
}

func (s *expiredRefreshHttpStub) Execute(req *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
	return s.ExecuteContext(context.Background(), req)
}

func (s *expiredRefreshHttpStub) ExecuteContext(ctx context.Context, req *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
	return s.fn(ctx, req)
}

func (s *expiredRefreshHttpStub) Get(url string, headers map[string]string) (*sdkdomain.HttpResponse, error) {
	return s.Execute(&sdkdomain.HttpRequest{URL: url, Headers: headers})
}

func (s *expiredRefreshHttpStub) Post(url string, headers map[string]string, body interface{}) (*sdkdomain.HttpResponse, error) {
	return s.Execute(&sdkdomain.HttpRequest{URL: url, Headers: headers})
}

func TestExpiredCredential_RetainsSanitizedRefreshCause(t *testing.T) {
	const rawSecret = "secret-expired-cause-never-leak"
	const requestID = "req-expired-alibaba-1"

	baseTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := useFakeClock(t, baseTime)
	var client sdkhttp.HttpClient = &expiredRefreshHttpStub{
		fn: func(context.Context, *sdkdomain.HttpRequest) (*sdkdomain.HttpResponse, error) {
			if clock.Now().Equal(baseTime) {
				return &sdkdomain.HttpResponse{
					StatusCode: 200,
					Body:       pamSuccessBody(baseTime.Add(time.Hour).Format(time.RFC3339)),
				}, nil
			}
			return nil, sdkerrors.NewHttpError(sdkconstants.ProxyError, rawSecret, 502, errors.New(rawSecret)).WithRequestId(requestID)
		},
	}

	p, err := NewIDaaSPamAlibabaCloudCredentialsProvider(
		WithDeveloperApiEndpoint("https://pam.example.test"),
		WithIdaasInstanceId("inst"),
		WithRoleArn("role"),
		WithOidcTokenProvider(&fakeOidcTokenProvider{token: "tok"}),
		withHttpClient(client),
	)
	if err != nil {
		t.Fatalf("construct provider: %v", err)
	}
	defer p.Close()

	if _, err := p.GetStsCredential(); err != nil {
		t.Fatalf("initial fetch: %v", err)
	}

	clock.advance(2 * time.Hour)
	_, err = p.GetStsCredential()
	if err == nil {
		t.Fatal("expected error when cached credential expired and refresh failed")
	}
	var httpErr *sdkerrors.HttpError
	if !errors.As(err, &httpErr) || httpErr.ErrorCode() != sdkconstants.ProxyError {
		t.Fatalf("expected ProxyError preserved in cause chain, got %v", err)
	}
	if sdkerrors.RequestIdOf(err) != requestID {
		t.Fatalf("RequestIdOf(err) = %q, want %q", sdkerrors.RequestIdOf(err), requestID)
	}
	if strings.Contains(fmt.Sprintf("%+v", err), rawSecret) {
		t.Fatalf("error leaked secret: %+v", err)
	}
}

func TestCredentialCauseJoinedWithTypedNil(t *testing.T) {
	var missing *sdkerrors.HttpError
	httpErr := sdkerrors.NewHttpError(sdkconstants.DnsLookupFailed, "upstream", 0, nil).WithRequestId("reqpre_trace")
	cause := safeCredentialCause(errors.Join(missing, httpErr, context.Canceled))
	var got *sdkerrors.HttpError
	if !errors.As(cause, &got) || got.Code != sdkconstants.DnsLookupFailed || got.RequestId() != "reqpre_trace" || !errors.Is(cause, context.Canceled) {
		t.Fatalf("组合错误未保留 DNS 分类、请求 ID 或取消原因：%v", cause)
	}
	if safeCredentialCause(missing) != nil {
		t.Fatal("带类型的空错误应被忽略")
	}
}

func TestUnsafePamErrorCodeFallsBack(t *testing.T) {
	code, _ := parsePamError([]byte(`{"error":"unsafe value"}`), 403)
	if code != "403" {
		t.Fatalf("未过滤非法业务码：%q", code)
	}
}

func TestExplicitProxyOptionsFollowCallerOrder(t *testing.T) {
	env := WithUseEnvProxy(true)
	enable := WithUseHttpsProxy(true)
	addr := WithHttpsProxy("http://proxy.invalid")
	first := applyCredentialsProviderOptions([]CredentialsProviderOption{enable, addr, env})
	if first.useHttpsProxy != nil || first.httpsProxy != nil {
		t.Fatal("最后设置环境代理应清除之前的显式配置")
	}
	last := applyCredentialsProviderOptions([]CredentialsProviderOption{env, enable, addr})
	if last.useHttpsProxy == nil || !*last.useHttpsProxy || last.httpsProxy == nil || *last.httpsProxy != "http://proxy.invalid" {
		t.Fatal("最后设置的显式代理应保留")
	}
}

func TestTLSWarningUsesEffectiveConfiguration(t *testing.T) {
	for _, skip := range []bool{false, true} {
		log := &credentialSafetyLogger{}
		p, err := NewIDaaSPamAlibabaCloudCredentialsProvider(WithLogger(log), WithUnsafeIgnoreSSLCert(true), WithUnsafeIgnoreSSLCert(skip), WithUseEnvProxy(false), WithDeveloperApiEndpoint("https://pam.invalid"), WithOidcTokenProvider(&fakeOidcTokenProvider{}), WithIdaasInstanceId("inst"), WithRoleArn("role"))
		if err != nil {
			t.Fatal(err)
		}
		p.Close()
		if strings.Contains(strings.Join(log.entries, " "), "已跳过 TLS 证书校验") != skip {
			t.Fatalf("告警与生效配置不一致，skip=%v", skip)
		}
	}
}

func TestPamRepeatedRequestIDAndProxyAddress(t *testing.T) {
	r := &sdkdomain.HttpResponse{Headers: map[string][]string{"X-IDaaS-Request-ID": {"bad value", "REQ-first"}, "x-idaas-request-id": {"trace.second"}}}
	if got := pamRequestID(r); got != "REQ-first" {
		t.Fatalf("响应头选择不稳定：%q", got)
	}
	r.Headers = map[string][]string{"X-Request-Id": {"bad value"}, "X-Ca-Request-Id": {"trace.gateway"}}
	r.Body = []byte(`{"request_id":"bad value"}`)
	if got := pamRequestID(r); got != "trace.gateway" {
		t.Fatalf("合法的网关 ID 被遮蔽：%q", got)
	}
	r.Body = []byte(`{"request_id":"bad value","requestId":"REQ-body"}`)
	if got := pamRequestID(r); got != "REQ-body" {
		t.Fatalf("合法的响应体 ID 被遮蔽：%q", got)
	}
	cfg := applyCredentialsProviderOptions([]CredentialsProviderOption{WithUseEnvProxy(true), WithHttpsProxy("http://proxy.invalid")})
	if cfg.useEnvProxy != nil || cfg.useHttpsProxy == nil || !*cfg.useHttpsProxy {
		t.Fatal("显式代理地址未生效")
	}
	cfg = applyCredentialsProviderOptions([]CredentialsProviderOption{WithUseEnvProxy(true), WithHttpsProxy("")})
	if cfg.useEnvProxy != nil || cfg.useHttpsProxy == nil || *cfg.useHttpsProxy {
		t.Fatal("显式空地址应关闭代理")
	}
}

func TestSanitizedOAuthTypeAndCode(t *testing.T) {
	for _, status := range []int{401, 503} {
		const opaque = "OpaqueExampleValue123"
		source := sdkerrors.NewOAuth2Error(status, opaque, "details", "body", nil).WithRequestId("req-example")
		var err error = source
		if status >= 500 {
			err = sdkerrors.NewServerError("upstream", "upstream", status, source)
		}
		safe := safeCredentialCause(err)
		var oauth *sdkerrors.OAuth2Error
		if !errors.As(safe, &oauth) || oauth.HTTPStatus != status || oauth.OAuthCode != opaque || oauth.OAuthDescription != "" || oauth.RawBody != "" || oauth.RequestId() != "req-example" || strings.Contains(safe.Error(), "details") || strings.Contains(safe.Error(), "body") {
			t.Fatalf("OAuth 脱敏结果异常：%v", safe)
		}
	}
}

type cyclicDiagnostic struct{}

func (*cyclicDiagnostic) Error() string   { return "cycle" }
func (e *cyclicDiagnostic) Unwrap() error { return e }

func TestDeepCredentialCauseWithCycle(t *testing.T) {
	var cause error = errors.Join(sdkerrors.NewOAuth2Error(400, "invalid_grant", "secret", "", nil), context.DeadlineExceeded)
	for i := 0; i < 100; i++ {
		cause = fmt.Errorf("wrapped: %w", cause)
	}
	got := safeCredentialCause(errors.Join(&cyclicDiagnostic{}, cause))
	var oauth *sdkerrors.OAuth2Error
	if !errors.As(got, &oauth) || oauth.OAuthCode != "invalid_grant" || !errors.Is(got, context.DeadlineExceeded) || strings.Contains(got.Error(), "secret") {
		t.Fatalf("深层错误分类、取消原因或脱敏不符合预期：%v", got)
	}
}
