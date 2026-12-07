package constants

import "testing"

// TestWireContractConstants checks PAM protocol fields and public adapter error codes.
func TestWireContractConstants(t *testing.T) {
	cases := []struct{ name, got, want string }{
		// --- 请求契约 ---
		{"ObtainAccessCredentialPath", ObtainAccessCredentialPath,
			"/v2/%s/cloudAccountRoles/_/actions/obtainAccessCredential"},
		{"CloudAccountRoleExternalId", CloudAccountRoleExternalId, "cloudAccountRoleExternalId"},

		// --- 响应解析契约 ---
		{"CloudAccountRoleAccessCredential", CloudAccountRoleAccessCredential, "cloudAccountRoleAccessCredential"},
		{"AlibabaCloudStsToken", AlibabaCloudStsToken, "alibabaCloudStsToken"},
		{"PAMAccessKeyId", PAMAccessKeyId, "accessKeyId"},
		{"PAMAccessKeySecret", PAMAccessKeySecret, "accessKeySecret"},
		{"PAMSecurityToken", PAMSecurityToken, "securityToken"},
		{"PAMExpiration", PAMExpiration, "expiration"},

		// --- SDK error codes ---
		{"HttpRequestFailed", HttpRequestFailed, "HttpRequestFailed"},
		{"OAuthRequestFailed", OAuthRequestFailed, "OAuthRequestFailed"},
		{"InvalidConfiguration", InvalidConfiguration, "InvalidConfiguration"},
		{"CacheRefreshFailed", CacheRefreshFailed, "CacheRefreshFailed"},
		{"CredentialRequestFailed", CredentialRequestFailed, "CredentialRequestFailed"},
		{"ServerError", ServerError, "ServerError"},
		{"ClientError", ClientError, "ClientError"},

		{"InvalidParameter", InvalidParameter, "InvalidParameter"},
		{"OidcTokenError", OidcTokenError, "OidcTokenError"},
		{"HttpError", HttpError, "HttpError"},
		{"PamApiError", PamApiError, "PamApiError"},
		{"ParseError", ParseError, "ParseError"},
		{"CredentialExpired", CredentialExpired, "CredentialExpired"},
		{"ExpiredPamCredential", ExpiredPamCredential, "ExpiredPamCredential"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q",
				c.name, c.got, c.want)
		}
	}
}
