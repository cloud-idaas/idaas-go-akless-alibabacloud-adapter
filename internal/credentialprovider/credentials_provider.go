// Package credentialprovider 实现 Alibaba Cloud akless 适配层的凭证提供者。
//
// 通过 IDaaS PAM Developer API 用 OIDC Token（来自核心 SDK）换取阿里云 STS 临时凭证，
// 并适配 github.com/aliyun/credentials-go 的 Credential 接口，供阿里云各服务 SDK 使用。
package credentialprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/constants"
	"github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/domain"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	sdkconfig "github.com/cloud-idaas/idaas-go-core-sdk/config"
	sdkconstants "github.com/cloud-idaas/idaas-go-core-sdk/constants"
	sdkdomain "github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	sdkerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"

	"github.com/aliyun/credentials-go/credentials"
)

// IDaaSPamAlibabaCloudCredentialsProvider 通过 IDaaS PAM Developer API 获取阿里云 STS 凭证，
// 并实现 github.com/aliyun/credentials-go/credentials.Credential 接口。
//
// 缓存与刷新复用核心 SDK 的 cache.CachedResultSupplier（StaleValueBehaviorRefresh +
// singleflight），并按核心 SDK 的双时间点模型回填三段寿命点（见 refreshCredential）：
// PrefetchTime=寿命 2/3 处（越过则后台预取，不阻塞业务请求）、StaleTime=4/5 处（越过则
// 同步刷新，首个请求执行、其余并发请求由 singleflight 合并等待）、ExpiresAt=STS 真实
// 过期时间。默认 LENIENT 在刷新失败时允许回退到未过期缓存；STRICT 传播等待刷新失败。
type IDaaSPamAlibabaCloudCredentialsProvider struct {
	durationSeconds *int
	roleArn         string

	oidcTokenProvider    provider.OidcTokenProvider
	connectTimeout       int
	readTimeout          int
	idaasInstanceId      string
	developerApiEndpoint string
	developerApiPath     string
	httpClient           sdkhttp.HttpClient
	userAgent            string
	logger               logger.Logger
	supplier             *cache.CachedResultSupplier[*domain.AlibabaCloudStsCredential]
}

// 编译期断言：IDaaSPamAlibabaCloudCredentialsProvider 必须实现 credentials-go 的 Credential 接口。
// 上游 SDK 升级若变更接口签名，此处立即编译失败，避免把适配缺陷推迟到用户调用点。
var _ credentials.Credential = (*IDaaSPamAlibabaCloudCredentialsProvider)(nil)

// String omits the injected credential source and cached state.
func (IDaaSPamAlibabaCloudCredentialsProvider) String() string {
	return "IDaaSPamAlibabaCloudCredentialsProvider{redacted}"
}

// GoString omits credentials in Go-syntax diagnostics.
func (p IDaaSPamAlibabaCloudCredentialsProvider) GoString() string { return p.String() }

// NewIDaaSPamAlibabaCloudCredentialsProvider 创建通用凭证提供者（functional options）。
//
// 必填参数：developerApiEndpoint、idaasInstanceId、
// credentialProvider（或 oidcTokenProvider）、roleArn。缺一抛 ConfigError(InvalidParameter)。
//
// roleArn 未显式传入时，从环境变量 ALIBABA_CLOUD_ROLE_ARN 兜底（constants.RoleArnEnvVar），
// 对齐 Java/Python 适配层在 roleArn 为空时的环境变量回退行为。
func NewIDaaSPamAlibabaCloudCredentialsProvider(opts ...CredentialsProviderOption) (*IDaaSPamAlibabaCloudCredentialsProvider, error) {
	return newAlibabaCloudCredentialsProvider(applyCredentialsProviderOptions(opts))
}

func applyCredentialsProviderOptions(opts []CredentialsProviderOption) *credentialsProviderConfig {
	cfg := &credentialsProviderConfig{
		connectTimeout: defaultConnectTimeout,
		readTimeout:    defaultReadTimeout,
	}
	for _, opt := range opts {
		opt(cfg)
	}
	return cfg
}

func newAlibabaCloudCredentialsProvider(cfg *credentialsProviderConfig) (*IDaaSPamAlibabaCloudCredentialsProvider, error) {
	if cfg.failureMode != nil && *cfg.failureMode != enums.FailureModeStrict && *cfg.failureMode != enums.FailureModeLenient {
		return nil, sdkerrors.NewConfigError(constants.InvalidParameter, "failureMode must be STRICT or LENIENT", nil)
	}

	const minDurationSeconds, maxDurationSeconds = 900, 43200
	if cfg.durationSeconds != nil && (*cfg.durationSeconds < minDurationSeconds || *cfg.durationSeconds > maxDurationSeconds) {
		message := fmt.Sprintf("durationSeconds must be between %d and %d, got %d",
			minDurationSeconds, maxDurationSeconds, *cfg.durationSeconds)
		return nil, sdkerrors.NewConfigError(constants.InvalidParameter, message, nil)
	}
	if cfg.roleArn == "" {
		// 未显式传入 roleArn 时，从环境变量兜底（对齐 Java/Python 适配层）。
		cfg.roleArn = os.Getenv(constants.RoleArnEnvVar)
	}
	if cfg.roleArn == "" {
		return nil, sdkerrors.NewConfigError(constants.InvalidParameter,
			"roleArn cannot be empty (set roleArn or "+constants.RoleArnEnvVar+" env var)", nil)
	}
	if cfg.idaasInstanceId == "" {
		return nil, sdkerrors.NewConfigError(constants.InvalidParameter, "idaasInstanceId cannot be empty", nil)
	}
	if hasControlChars(cfg.developerApiEndpoint) {
		return nil, sdkerrors.NewConfigError(constants.InvalidParameter, "developerApiEndpoint contains a control character", nil)
	}
	endpoint := normalizeEndpoint(cfg.developerApiEndpoint)
	if endpoint == "" {
		return nil, sdkerrors.NewConfigError(constants.InvalidParameter, "developerApiEndpoint must specify an HTTP(S) host", nil)
	}
	if cfg.requireHTTPS && strings.HasPrefix(endpoint, "http://") {
		return nil, sdkerrors.NewConfigError(sdkconstants.InsecureTLSDisallowed, "HTTP PAM endpoint requires allowInsecureEndpoint in Core configuration", nil)
	}

	// 确定 OIDC Token 来源：优先显式注入的 OidcTokenProvider，否则用 CredentialProvider 桥接。
	var oidcTokenProvider provider.OidcTokenProvider
	switch {
	case cfg.oidcTokenProvider != nil:
		oidcTokenProvider = cfg.oidcTokenProvider
	case cfg.credentialProvider != nil:
		oidcTokenProvider = &oidcTokenAdapter{credProvider: cfg.credentialProvider}
	default:
		return nil, sdkerrors.NewConfigError(constants.InvalidParameter,
			"credentialProvider or oidcTokenProvider must be set", nil)
	}

	// logger 注入与回退：与核心 SDK factory.effectiveLogger() 口径一致——
	// 未注入 WithLogger 时回退 logger.Default()（一次性的 stderr 提示）。生产应
	// 通过 WithLogger 或进程级 logger.SetDefault 注入真实实现，否则刷新失败降级
	// 告警（refreshCredential defer）只会向 stderr 打一次后静默。
	pLogger := cfg.logger
	if pLogger == nil {
		pLogger = logger.Default()
	}

	userAgent, err := sdkhttp.BuildUserAgentWithModule(cfg.userAgentConfiguration, adapterModulePath, sdkVersion)
	if err != nil {
		return nil, err
	}
	httpClient, err := newHTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.unsafeIgnoreSSLCert && cfg.httpClient == nil && strings.HasPrefix(endpoint, "https://") {
		pLogger.Warn(context.Background(), "PAM STS 已跳过 TLS 证书校验，令牌与临时凭据可能被截获，仅限本地调试使用")
	}
	p := &IDaaSPamAlibabaCloudCredentialsProvider{
		userAgent:            userAgent,
		durationSeconds:      cfg.durationSeconds,
		roleArn:              cfg.roleArn,
		oidcTokenProvider:    oidcTokenProvider,
		connectTimeout:       cfg.connectTimeout,
		readTimeout:          cfg.readTimeout,
		idaasInstanceId:      cfg.idaasInstanceId,
		developerApiEndpoint: endpoint,
		// PathEscape 防御性转义 instanceId，避免异常输入破坏 URL path 结构。
		developerApiPath: fmt.Sprintf(constants.ObtainAccessCredentialPath, url.PathEscape(cfg.idaasInstanceId)),
		httpClient:       httpClient,
		logger:           pLogger,
	}

	mode := enums.FailureModeLenient
	if cfg.failureMode != nil {
		mode = *cfg.failureMode
	}
	// 默认与显式 LENIENT 使用相同的硬过期和刷新失败策略。
	p.supplier = cache.NewCachedResultSupplier[*domain.AlibabaCloudStsCredential](
		p.refreshCredential,
		enums.StaleValueBehaviorRefresh,
	).WithTokenPolicy(mode)

	// 预检（可选）：立即换取一次 STS 验证链路，配置类错误 fail-fast。
	if cfg.preflight {
		if _, err := p.GetStsCredential(); err != nil {
			_ = p.Close()
			return nil, err
		}
	}

	return p, nil
}

// GetCredential 实现 credentials.Credential 接口，返回阿里云通用凭证模型。
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetCredential() (*credentials.CredentialModel, error) {
	cred, err := p.GetStsCredential()
	if err != nil {
		return nil, err
	}
	return &credentials.CredentialModel{
		AccessKeyId:     strPtr(cred.AccessKeyId),
		AccessKeySecret: strPtr(cred.AccessKeySecret),
		SecurityToken:   strPtr(cred.SecurityToken),
		Type:            strPtr(constants.OIDCRoleArnCredentialType),
	}, nil
}

// GetStsCredential 返回原始 STS 凭证（从缓存或刷新）。
//
// 默认与显式 LENIENT 在刷新失败时可返回仍有效的缓存；STRICT 传播等待刷新失败。
// 无有效缓存可回退时传播脱敏后的刷新错误，保留 PAM 业务错误码；不返回过期凭据。
// PAM 返回已过期凭据时错误码为 ExpiredPamCredential，交付前过期时为 CredentialExpired。
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetStsCredential() (*domain.AlibabaCloudStsCredential, error) {
	return p.GetStsCredentialWithContext(context.Background())
}

// GetStsCredentialWithContext 返回原始 STS 凭证，并让调用方的 ctx 参与凭证请求的生命周期。
//
// ctx 约束的是**等待**：核心 SDK 把刷新与单个请求解耦（一次刷新由 leader 触发、并发请求经
// singleflight 合并），调用方 ctx 取消 / 超时时本方法立即返回 CacheError(ClientRequestCanceled)，
// 不再干等刷新完成；在飞的刷新继续执行并把结果写入缓存，供后续请求直接命中。缓存命中、
// singleflight、失败降级与过期 fail-fast 语义与 GetStsCredential 完全一致。
// ctx 为 nil 时按 context.Background() 处理（兼容上游 SDK 传入 nil ctx 的场景）。
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetStsCredentialWithContext(ctx context.Context) (*domain.AlibabaCloudStsCredential, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	result, err := p.supplier.GetWithContextAndCause(ctx)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, sdkerrors.NewCacheError(sdkconstants.ClientRequestCanceled,
			"credential request canceled or deadline exceeded", safeCredentialCause(ctxErr))
	}
	// 核心 SDK 在交付时发现凭据已过期；统一转成适配层过期错误。
	if err != nil && !errors.Is(err, cache.ErrStaleCredentialReturned) {
		return nil, err
	}
	// 取时点统一用核心 SDK 的可注入时钟（cache.GetClock()），与 CachedResultSupplier
	// 判定 stale/expired 所用的时钟源保持一致：否则两者在测试或宿主重配时钟时口径不一。
	// 默认时钟即系统时钟，生产行为不变。
	if result == nil || result.Value == nil || !result.Value.Expiration.After(cache.GetClock().Now()) {
		return nil, sdkerrors.NewCredentialError(constants.CredentialExpired,
			"STS credential is unavailable or has expired before delivery", err)
	}
	credential := *result.Value
	return &credential, nil
}

// GetAccessKeyId 实现 credentials.Credential（deprecated，委托 GetCredential）。
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetAccessKeyId() (*string, error) {
	c, err := p.GetCredential()
	if err != nil {
		return nil, err
	}
	return c.AccessKeyId, nil
}

// GetAccessKeySecret 实现 credentials.Credential（deprecated，委托 GetCredential）。
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetAccessKeySecret() (*string, error) {
	c, err := p.GetCredential()
	if err != nil {
		return nil, err
	}
	return c.AccessKeySecret, nil
}

// GetSecurityToken 实现 credentials.Credential（deprecated，委托 GetCredential）。
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetSecurityToken() (*string, error) {
	c, err := p.GetCredential()
	if err != nil {
		return nil, err
	}
	return c.SecurityToken, nil
}

// GetBearerToken 实现 credentials.Credential（akless 模式不使用 Bearer Token）。
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetBearerToken() *string {
	return strPtr("")
}

// GetType 实现 credentials.Credential，返回 akless 流程的凭证类型标识。
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetType() *string {
	return strPtr(constants.OIDCRoleArnCredentialType)
}

// refreshCredential 调用 PAM Developer API 获取新的阿里云 STS 凭证（缓存刷新回调）。
//
// ctx 由核心 SDK 的 CachedResultSupplier 注入：同步刷新与后台预取共用同一个"宿主 baseCtx
// + asyncRefreshTimeout"派生的刷新 ctx（不绑定任一调用方请求）。本方法把它继续透传给 OIDC
// 获取与 PAM HTTP 调用，使整条刷新链路受统一超时 / 宿主取消约束，而不只靠 connect/read 两
// 段分段超时兜底。
//
// 刷新失败时，CachedResultSupplier 的 StaleValueBehaviorRefresh 会吞掉错误、降级返回旧缓存凭证，
// 导致 PAM 故障对调用方"无声"。此处用 defer 在返回错误前记录 p.logger.Warn，使 PAM 中断在
// provider 侧可观测（而非只能从下游业务 403 反推）。logger 经 WithLogger 注入，未注入时
// 回退 logger.Default()（与核心 SDK factory.effectiveLogger() 口径一致）；走核心 SDK logger
// 包而非 log/slog，与核心 SDK 的 logger 抽象保持一致（并非受工具链下限约束）。
func (p *IDaaSPamAlibabaCloudCredentialsProvider) refreshCredential(
	ctx context.Context,
) (result *cache.RefreshResult[*domain.AlibabaCloudStsCredential], err error) {
	defer func() {
		if err != nil {
			p.logger.Warn(ctx,
				"IDaaSPamAlibabaCloudCredentialsProvider: STS credential refresh failed; "+
					"may degrade to cached credential if still valid",
				"error", err)
		}
	}()

	// nil ctx 兜底：refreshFunc 由核心 SDK 调用，正常不会传 nil；防御自定义调用方/测试直调。
	if ctx == nil {
		ctx = context.Background()
	}

	// 1. 从核心 SDK 获取 OIDC Token（AccessToken）作为 Bearer Token。
	//    ctx 交给 provider，使其可取消/限时核心 SDK 内的 Token Endpoint / 元数据服务调用。
	token, err := p.oidcTokenProvider.GetOidcTokenWithContext(ctx)
	if err != nil {
		return nil, sdkerrors.NewCredentialError(constants.OidcTokenError, "failed to get OIDC token", safeCredentialCause(err))
	}
	if token == "" {
		return nil, sdkerrors.NewCredentialError(constants.OidcTokenError,
			"OIDC token is empty, check core SDK credential provider configuration", nil)
	}

	// 2. 构建 PAM 请求：GET {endpoint}{path}?cloudAccountRoleExternalId={roleArn}
	queryParams := url.Values{}
	queryParams.Set(constants.CloudAccountRoleExternalId, p.roleArn)
	if p.durationSeconds != nil {
		queryParams.Set(constants.DurationSeconds, strconv.Itoa(*p.durationSeconds))
	}

	requestURL := p.developerApiEndpoint + p.developerApiPath
	headers := map[string]string{
		sdkconstants.HeaderAuthorization: "Bearer " + token,
		sdkconstants.HeaderUserAgent:     p.userAgent,
		sdkconstants.HeaderAccept:        sdkconstants.ContentTypeJson,
	}
	httpRequest := &sdkdomain.HttpRequest{
		Method:      enums.HttpMethodGet,
		URL:         requestURL,
		Headers:     headers,
		QueryParams: queryParams,
	}

	// 3. 执行 HTTP 调用（ExecuteContext 透传 ctx，支持请求级取消与 deadline）。
	httpResponse, retryMetadata, err := sdkhttp.ExecuteContextWithRetryMetadata(p.httpClient, ctx, httpRequest)
	if err != nil {
		return nil, sdkerrors.WithRetryMetadata(sdkerrors.NewCredentialError(constants.HttpError, "failed to call PAM API", safeCredentialCause(err)), retryMetadata)
	}

	if httpResponse == nil {
		return nil, sdkerrors.NewCredentialError(constants.HttpError, "empty PAM HTTP response", nil)
	}

	// 4. 非 2xx：按 4xx/5xx 分流抛错。
	if !httpResponse.IsSuccess() {
		code, msg := parsePamError(httpResponse.Body, httpResponse.StatusCode)
		requestID := pamRequestID(httpResponse)
		if httpResponse.StatusCode >= 500 {
			return nil, sdkerrors.WithRetryMetadata(sdkerrors.NewServerError(code, msg, httpResponse.StatusCode, nil).WithRequestId(requestID), retryMetadata)
		}
		return nil, sdkerrors.WithRetryMetadata(sdkerrors.NewClientError(code, msg, nil).WithRequestId(requestID), retryMetadata)
	}

	// 5. 解析响应：cloudAccountRoleAccessCredential.alibabaCloudStsToken。
	var responseMap map[string]interface{}
	if err := json.Unmarshal(httpResponse.Body, &responseMap); err != nil {
		return nil, sdkerrors.NewCredentialError(constants.ParseError, "failed to parse PAM response", nil)
	}

	accessCredential, ok := responseMap[constants.CloudAccountRoleAccessCredential].(map[string]interface{})
	if !ok {
		return nil, sdkerrors.NewCredentialError(constants.ParseError,
			"PAM response missing 'cloudAccountRoleAccessCredential' field", nil)
	}

	stsToken, ok := accessCredential[constants.AlibabaCloudStsToken].(map[string]interface{})
	if !ok {
		return nil, sdkerrors.NewCredentialError(constants.ParseError,
			"PAM response missing 'alibabaCloudStsToken' field", nil)
	}

	accessKeyId, _ := stsToken[constants.PAMAccessKeyId].(string)
	accessKeySecret, _ := stsToken[constants.PAMAccessKeySecret].(string)
	securityToken, _ := stsToken[constants.PAMSecurityToken].(string)

	if accessKeyId == "" || accessKeySecret == "" || securityToken == "" {
		// 仅说明缺失字段名，不外吐原始 body——2xx 响应体可能包含已下发的 AK/SK/Token，
		// 把整包拼进 error message 会让凭据随错误对象外溢到上游日志/可观测链路。
		var missing []string
		if accessKeyId == "" {
			missing = append(missing, constants.PAMAccessKeyId)
		}
		if accessKeySecret == "" {
			missing = append(missing, constants.PAMAccessKeySecret)
		}
		if securityToken == "" {
			missing = append(missing, constants.PAMSecurityToken)
		}
		return nil, sdkerrors.NewCredentialError(constants.ParseError,
			fmt.Sprintf("PAM response has empty STS fields: %s", strings.Join(missing, ", ")), nil)
	}

	expiration, err := credentialExpiration(accessCredential, stsToken)
	if err != nil {
		return nil, err
	}

	// 6. 所有缓存时间点均基于服务端给出的较早期限，不延长实际有效期。
	now := cache.GetClock().Now()
	expiresIn := expiration.Sub(now)
	if expiresIn <= 0 {
		// PAM 返回的过期时间已不晚于当前时间（时钟偏移 / PAM 异常）。若照常返回"成功"，
		// supplier 会提交一个永不通过取时校验的值且不记录刷新失败：仍有效的旧缓存被过期
		// 值顶掉，之后每个请求都同步重刷 PAM（刷新"成功"不走退避窗口），而每个调用方都
		// 只拿到 CredentialExpired。改为按刷新失败处理：进入 staleRetryBackoff 退避窗口，
		// 降级沿用仍有效的旧缓存，fail-fast 语义不变但异常窗口内的 PAM 调用有界。
		return nil, sdkerrors.NewCredentialError(constants.ExpiredPamCredential,
			"PAM returned an already-expired credential", nil)
	}
	prefetchTime := expiration.Add(-expiresIn / 3) // 2/3 寿命点：后台预取
	staleTime := expiration.Add(-expiresIn / 5)    // 4/5 寿命点：同步刷新

	credential := &domain.AlibabaCloudStsCredential{
		AccessKeyId:     accessKeyId,
		AccessKeySecret: accessKeySecret,
		SecurityToken:   securityToken,
		Expiration:      expiration,
	}

	// ExpiresAt 是 STS 真实过期时间（v0.1.0-alpha.3 时代此处塞的是预取点，语义已被
	// 核心 SDK 拆成三个时间点）；过期值是否可用由 GetStsCredentialWithContext 按凭证
	// 自身 Expiration 二次校验，保证永不把过期凭证交给下游。
	return &cache.RefreshResult[*domain.AlibabaCloudStsCredential]{
		Value:        credential,
		PrefetchTime: prefetchTime,
		StaleTime:    staleTime,
		ExpiresAt:    expiration,
	}, nil
}

// parsePamError 透传协议错误码；错误描述仅包含 HTTP 状态。
func parsePamError(body []byte, statusCode int) (code, msg string) {
	code = constants.PamApiError
	var errResp struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	if err := json.Unmarshal(body, &errResp); err == nil {
		if safeErrorCodePattern.MatchString(errResp.Error) {
			code = errResp.Error
		} else if safeErrorCodePattern.MatchString(errResp.Code) {
			code = errResp.Code
		} else if (errResp.Error != "" || errResp.Code != "") && statusCode >= 400 && statusCode <= 599 {
			code = strconv.Itoa(statusCode)
		}
	}
	msg = fmt.Sprintf("PAM API returned status %d", statusCode)
	return code, msg
}

var (
	safeErrorCodePattern = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z0-9_.-]{0,127}|[3-5][0-9]{2})$`)
	safeRequestIDPattern = regexp.MustCompile(`^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|(?i:(?:req|trace)[_.:-][a-z0-9_.:-]{1,120}|req(?:pre|daily|zdaily)_[a-z0-9_-]{1,119}|[0-7][0-9a-hjkmnp-tv-z]{25}))$`)
)

var safeTransportMessages = map[string]string{
	sdkconstants.ConnectTimeOut:     "Connect Timeout",
	sdkconstants.ReadTimeOut:        "Read Timeout",
	sdkconstants.TlsHandshakeFailed: "TLS handshake or certificate verification failed",
	sdkconstants.ProxyError:         "Proxy connection or tunnel negotiation failed",
	sdkconstants.ProxyConnectError:  "Proxy connection timed out",
	sdkconstants.DnsLookupFailed:    "DNS resolution failed",
	sdkconstants.ConnectionReset:    "Connection reset by peer",
	sdkconstants.ConnectionRefused:  "Connection refused",
	sdkconstants.ConnectError:       "Connection failed",
	sdkconstants.ResponseTruncated:  "Response body truncated",
	sdkconstants.ResponseTooLarge:   "Response body exceeded size limit",
	sdkconstants.InvalidURL:         "Invalid request URL",
}

// pamRequestID 按稳定顺序选择首个合法的专用响应头值，最后回退到通用请求 ID。
func pamRequestID(response *sdkdomain.HttpResponse) string {
	return response.RequestIdMatching(safeRequestIDPattern.MatchString, "X-IDaaS-Request-ID")
}

func safeRequestID(value string) string {
	if safeRequestIDPattern.MatchString(value) {
		return value
	}
	return ""
}

// safeCredentialCause 仅保留可安全公开的错误分类、请求 ID 和取消原因。
func safeCredentialCause(err error) (result error) {
	defer func() { result = sdkerrors.CopyRetryMetadata(result, err) }()
	// 限制异常实现不断生成新节点或超宽分支时的资源消耗，超限仅保留已识别的分类。
	const maxNodes = 4096
	seen := make(map[error]struct{})
	nodes := []error{err}
	var sentinelCause error
	for i := 0; i < len(nodes); i++ {
		node := nonNilCredential(nodes[i])
		if node == nil {
			continue
		}
		// 仅对可安全比较的错误去重，避免带切片字段的错误作为 map 键引发 panic。
		if reflect.ValueOf(node).Comparable() {
			if _, ok := seen[node]; ok {
				continue
			}
			seen[node] = struct{}{}
		}
		// 保留自定义 Is 的哨兵语义，避免 errors.Is 先递归访问带类型 nil 的子节点。
		matcher, matches := node.(interface{ Is(error) bool })
		switch {
		case node == context.Canceled || (matches && matcher.Is(context.Canceled)):
			sentinelCause = context.Canceled
		case node == context.DeadlineExceeded || (matches && matcher.Is(context.DeadlineExceeded)):
			if sentinelCause == nil {
				sentinelCause = context.DeadlineExceeded
			}
		}
		// 同时支持单层包装和 errors.Join；限制遍历总量以容忍自定义错误中的环。
		if len(nodes) < maxNodes {
			switch wrapped := node.(type) {
			case interface{ Unwrap() []error }:
				children := wrapped.Unwrap()
				nodes = append(nodes, children[:min(len(children), maxNodes-len(nodes))]...)
			case interface{ Unwrap() error }:
				nodes = append(nodes, wrapped.Unwrap())
			}
		}
	}

	// 优先保留 OAuth 协议错误，避免外层包装掩盖状态或反射未经信任的错误码。
	for _, node := range nodes {
		if oauth, ok := node.(*sdkerrors.OAuth2Error); ok && oauth != nil {
			clean := oauth.Sanitized(sentinelCause).WithRequestId(safeRequestID(oauth.RequestId()))
			if clean.HTTPStatus >= 500 {
				return sdkerrors.NewServerError(clean.OAuthCode, "OAuth2 token request failed", clean.HTTPStatus, clean).WithRequestId(clean.RequestId())
			}
			return clean
		}
	}

	var fallback *sdkerrors.CredentialError
	for _, curr := range nodes {
		if nonNilCredential(curr) == nil {
			continue
		}
		if sanitized := sanitizeClassifiedSDKError(curr, sentinelCause); sanitized != nil {
			if credErr, ok := sanitized.(*sdkerrors.CredentialError); ok {
				if fallback == nil {
					fallback = credErr
				}
			} else {
				return sanitized
			}
		}
	}
	if fallback != nil {
		return fallback
	}
	return sentinelCause
}

func sanitizeClassifiedSDKError(err error, sentinelCause error) error {
	safeCode := func(raw string, status int, defaultCode string) string {
		if safeErrorCodePattern.MatchString(raw) {
			return raw
		}
		if status >= 400 && status <= 599 {
			return strconv.Itoa(status)
		}
		return defaultCode
	}
	safeStatus := func(status int) int {
		if status >= 100 && status <= 599 {
			return status
		}
		return 0
	}
	reqID := ""
	if typed, ok := err.(sdkerrors.IDaaSError); ok {
		reqID = safeRequestID(typed.RequestId())
	}

	switch e := err.(type) {
	case *sdkerrors.HttpError:
		if e == nil {
			return nil
		}
		status := safeStatus(e.StatusCode)
		if msg, ok := safeTransportMessages[e.Code]; ok {
			return sdkerrors.NewHttpError(e.Code, msg, status, sentinelCause).WithRequestId(reqID)
		}
		code := safeCode(e.Code, status, constants.HttpRequestFailed)
		return sdkerrors.NewHttpError(code, "HTTP request failed", status, sentinelCause).WithRequestId(reqID)
	case *sdkerrors.ServerError:
		if e == nil {
			return nil
		}
		status := safeStatus(e.StatusCode)
		return sdkerrors.NewServerError(safeCode(e.Code, status, constants.ServerError), "Server request failed", status, sentinelCause).WithRequestId(reqID)
	case *sdkerrors.ClientError:
		if e == nil {
			return nil
		}
		return sdkerrors.NewClientError(safeCode(e.Code, 0, constants.ClientError), "Client request failed", sentinelCause).WithRequestId(reqID)
	case *sdkerrors.ConfigError:
		if e == nil {
			return nil
		}
		return sdkerrors.NewConfigError(safeCode(e.Code, 0, constants.InvalidConfiguration), "Invalid configuration", sentinelCause).WithRequestId(reqID)
	case *sdkerrors.ConcurrentOperationError:
		if e == nil {
			return nil
		}
		return sdkerrors.NewConcurrentOperationError("Concurrent credential refresh failed", sentinelCause).WithRequestId(reqID)
	case *sdkerrors.CacheError:
		if e == nil {
			return nil
		}
		return sdkerrors.NewCredentialError(safeCode(e.Code, 0, constants.CacheRefreshFailed), "Credential cache refresh failed", sentinelCause).WithRequestId(reqID)
	case *sdkerrors.CredentialError:
		if e == nil {
			return nil
		}
		return sdkerrors.NewCredentialError(safeCode(e.Code, 0, constants.CredentialRequestFailed), "Credential acquisition failed", sentinelCause).WithRequestId(reqID)
	default:
		return nil
	}
}

// parseUTCDate accepts RFC3339 (including fractional seconds) and legacy space-separated dates.
func parseUTCDate(dateStr string) (time.Time, error) {
	if dateStr == "" {
		return time.Time{}, fmt.Errorf("empty expiration date")
	}
	formats := []string{
		time.RFC3339,                    // 2006-01-02T15:04:05Z07:00（含可选小数秒，覆盖 Z 与 +00:00）
		time.RFC3339Nano,                // 2006-01-02T15:04:05.999999999Z07:00（带可选小数秒）
		"2006-01-02 15:04:05",           // 空格分隔，无小数秒
		"2006-01-02 15:04:05.999999999", // 空格分隔，带可选小数秒
	}
	for _, format := range formats {
		if t, err := time.Parse(format, dateStr); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid expiration date")
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return true
		}
	}
	return false
}

// normalizeEndpoint 去除首尾 ASCII 空格与路径尾斜杠，拒绝控制字符，缺省协议为 HTTPS。
func normalizeEndpoint(endpoint string) string {
	s := strings.Trim(endpoint, " ")
	if s == "" || hasControlChars(s) {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	parsed, err := url.Parse(s)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") {
		return ""
	}
	if strings.HasSuffix(parsed.Host, ":") {
		return ""
	}
	if port := parsed.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			return ""
		}
	}
	return parsed.Scheme + "://" + parsed.Host + strings.TrimRight(parsed.EscapedPath(), "/")
}

func strPtr(s string) *string {
	return &s
}

// newHTTPClient 解析 HTTP 客户端：优先用注入的（测试），否则用核心 SDK 默认客户端。
func newHTTPClient(cfg *credentialsProviderConfig) (sdkhttp.HttpClient, error) {
	if cfg.httpClient != nil {
		return cfg.httpClient, nil
	}
	return sdkhttp.NewDefaultHttpClientWithProxy(&sdkconfig.HttpConfiguration{
		ConnectTimeout:      cfg.connectTimeout,
		ReadTimeout:         cfg.readTimeout,
		UnsafeIgnoreSSLCert: cfg.unsafeIgnoreSSLCert,
	}, &sdkconfig.ProxyConfiguration{
		UseEnvProxy:   cfg.useEnvProxy,
		UseHttpsProxy: cfg.useHttpsProxy,
		HttpsProxy:    cfg.httpsProxy,
	})
}

// --- 字段暴露（与 idaas-go-akless-aws-adapter 对齐）---

// Close releases idle connections and cache resources. It is safe to call repeatedly.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) Close() error {
	if closer, ok := p.httpClient.(sdkhttp.ResourceCloser); ok {
		closer.CloseIdleConnections()
	}
	if p.supplier != nil {
		return p.supplier.Close()
	}
	return nil
}

// GetRoleArn 返回云账号角色外部标识。
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetRoleArn() string { return p.roleArn }

// GetOIDCToken returns an empty string.
//
// Deprecated: Obtain an access token directly from the configured Core credential provider.
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetOIDCToken() string {
	return ""
}

// GetIdaasInstanceId 返回 IDaaS 实例 ID。
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetIdaasInstanceId() string {
	return p.idaasInstanceId
}

// GetDeveloperApiEndpoint 返回规范化的 PAM Developer API 端点。
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetDeveloperApiEndpoint() string {
	return p.developerApiEndpoint
}

// GetConnectTimeout 返回连接超时（毫秒）。
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetConnectTimeout() int { return p.connectTimeout }

// GetReadTimeout 返回读取超时（毫秒）。
func (p *IDaaSPamAlibabaCloudCredentialsProvider) GetReadTimeout() int { return p.readTimeout }

// LoggerFor returns the diagnostic logger shared with the service-specific adapters.
func LoggerFor(p *IDaaSPamAlibabaCloudCredentialsProvider) logger.Logger {
	return p.logger
}
