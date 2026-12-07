package constants

import sdkconstants "github.com/cloud-idaas/idaas-go-core-sdk/constants"

// 适配层本地错误码；PAM 返回的协议错误码直接透传，不在此枚举。
const (
	// InvalidParameter 必填参数缺失或非法。
	InvalidParameter = "InvalidParameter"

	// OidcTokenError 从核心 SDK 获取 OIDC Token 失败。
	OidcTokenError = "OidcTokenError"

	// HttpError 调用 PAM Developer API 时发生传输层错误。
	HttpError = "HttpError"

	// PamApiError PAM 非 2xx 响应中没有可用的协议错误码。
	PamApiError = "PamApiError"

	// ParseError PAM 响应解析失败或缺失字段。
	ParseError = "ParseError"

	// ExpiredPamCredential identifies an already-expired credential returned by PAM.
	ExpiredPamCredential = "ExpiredPamCredential"

	// CredentialExpired 凭据在交付前已过期。
	// 缓存过期且刷新失败时，传播刷新错误。
	CredentialExpired = "CredentialExpired"

	// HttpRequestFailed 脱敏的 HttpError 缺少有效错误码与状态码；PAM 调用的外层错误码为 HttpError。
	HttpRequestFailed = "HttpRequestFailed"
	// OAuthRequestFailed 保留此前定义的 OAuth 兜底码；当前未知 OAuth 协议码使用 Core 的 OAuth2Failed。
	OAuthRequestFailed = "OAuthRequestFailed"
	// InvalidConfiguration 脱敏的 ConfigError 缺少有效错误码。
	InvalidConfiguration = "InvalidConfiguration"
	// CacheRefreshFailed 脱敏的缓存刷新错误缺少有效错误码。
	CacheRefreshFailed = "CacheRefreshFailed"
	// CredentialRequestFailed 脱敏的 CredentialError 缺少有效错误码。
	CredentialRequestFailed = "CredentialRequestFailed"
	// ServerError 脱敏的服务端错误缺少有效错误码与状态码。
	ServerError = sdkconstants.ServerError
	// ClientError 脱敏的客户端错误缺少有效错误码与状态码。
	ClientError = sdkconstants.ClientError
)
