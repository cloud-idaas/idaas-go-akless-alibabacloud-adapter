//go:build integration

// ECS 端到端用例：验证通用 provider（credentials-go 路径）换取的 STS 凭证
// 可真实调用阿里云 ECS OpenAPI。
//
// 本仓不提供 ECS 专用适配器。这里用 RPC V1（HMAC-SHA1）签名直调
// DescribeInstances，验证该 STS 凭证的 ECS 请求签名与授权。
//
// 前置条件：
//   - 与 integration_test.go 相同的必需配置（cloud_idaas.json / IDAAS_CLIENT_SECRET /
//     ALIBABA_CLOUD_ROLE_ARN，兼容旧名 IDAAS_ROLE_ARN）；
//   - 角色需具备 ECS 只读权限（如 AliyunECSReadOnlyAccess 或自定义 ecs:Describe* 授权）。
//
// 可选环境变量：ECS_REGION（默认 cn-hangzhou）。
package pam

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestIntegration_ECS_DescribeInstances 全链路验证：
// PAM 换取 STS → 用该 STS 对 ECS OpenAPI 做 RPC V1 签名 → 真实查询 ECS 实例列表。
func TestIntegration_ECS_DescribeInstances(t *testing.T) {
	roleArn := requireIntegration(t)
	region := envOr("ECS_REGION", "cn-hangzhou")

	// 1. 通用 provider 取 STS（真实 PAM 链路）。
	provider, err := GetAlibabaCloudCredentialsProvider(roleArn)
	if err != nil {
		t.Fatalf("GetAlibabaCloudCredentialsProvider: %v", err)
	}
	model, err := provider.GetCredential()
	if err != nil {
		t.Fatalf("GetCredential: %v", err)
	}
	if model.AccessKeyId == nil || model.AccessKeySecret == nil || model.SecurityToken == nil {
		t.Fatal("credential model has empty fields")
	}

	// 2. 用 STS 凭证签名直调 ECS DescribeInstances。
	total, err := ecsRpcV1Get(region, "DescribeInstances",
		map[string]string{
			"Version":  "2014-05-26",
			"RegionId": region,
		},
		*model.AccessKeyId, *model.AccessKeySecret, *model.SecurityToken)
	if err != nil {
		t.Fatalf("call ECS API: %v", err)
	}

	t.Logf("ECS DescribeInstances(region=%s) ok, TotalCount=%d", region, total)
}

// ecsRpcV1Get validates DescribeInstances without exposing signed URLs or response contents.
func ecsRpcV1Get(region, action string, apiParams map[string]string, ak, sk, securityToken string) (int, error) {
	query := signRpcV1Query(ak, sk, securityToken, action, apiParams)
	endpoint := fmt.Sprintf("https://ecs.%s.aliyuncs.com/?%s", region, query)

	httpClient := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := httpClient.Get(endpoint)
	if err != nil {
		return 0, errors.New("ECS request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("ECS API returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, fmt.Errorf("read ECS response failed (HTTP %d)", resp.StatusCode)
	}
	var result struct {
		Code       string `json:"Code"`
		TotalCount *int   `json:"TotalCount"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return 0, errors.New("invalid ECS response")
	}
	if result.Code != "" {
		return 0, errors.New("ECS returned an API error")
	}
	if result.TotalCount == nil || *result.TotalCount < 0 {
		return 0, errors.New("ECS response has no valid TotalCount")
	}
	return *result.TotalCount, nil
}

// signRpcV1Query 按阿里云 RPC API 签名版本 1.0 构造已签名的 query string：
//
//	StringToSign = HTTPMethod + "&" + percentEncode("/") + "&" + percentEncode(canonicalQuery)
//	Signature    = Base64( HMAC-SHA1( AccessKeySecret + "&", StringToSign ) )
//
// STS 临时凭证需额外携带 SecurityToken 参数（参与签名）。
func signRpcV1Query(ak, sk, securityToken, action string, apiParams map[string]string) string {
	params := map[string]string{
		"Action":           action,
		"AccessKeyId":      ak,
		"Format":           "JSON",
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureNonce":   randomNonce(),
		"SignatureVersion": "1.0",
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
	}
	if securityToken != "" {
		params["SecurityToken"] = securityToken
	}
	for k, v := range apiParams {
		params[k] = v
	}

	// 按 key 排序构造规范化请求串。
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonical bytes.Buffer
	for i, k := range keys {
		if i > 0 {
			canonical.WriteByte('&')
		}
		canonical.WriteString(percentEncodeRfc3986(k))
		canonical.WriteByte('=')
		canonical.WriteString(percentEncodeRfc3986(params[k]))
	}

	stringToSign := "GET&" + percentEncodeRfc3986("/") + "&" + percentEncodeRfc3986(canonical.String())
	mac := hmac.New(sha1.New, []byte(sk+"&"))
	mac.Write([]byte(stringToSign))
	signature := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	return canonical.String() + "&Signature=" + percentEncodeRfc3986(signature)
}

// percentEncodeRfc3986 做 RFC 3986 百分号编码（阿里云 RPC 签名要求的编码方式）：
// 基于 url.QueryEscape 修正空格（+→%20）、星号（*→%2A）、波浪号（%7E→~）。
func percentEncodeRfc3986(s string) string {
	return strings.NewReplacer("+", "%20", "*", "%2A", "%7E", "~").Replace(url.QueryEscape(s))
}

// randomNonce 生成请求唯一标识（防重放）。
func randomNonce() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return fmt.Sprintf("%x", b)
}
