package ossv1

import (
	"fmt"
	"strings"
	"testing"
)

func TestSDKCredentialAccessAndFormatting(t *testing.T) {
	c := &ossV1Credentials{"fixture-id", "fixture-secret", "fixture-session"}
	if c.GetAccessKeyID() != "fixture-id" || c.GetAccessKeySecret() != "fixture-secret" || c.GetSecurityToken() != "fixture-session" {
		t.Fatal("OSS credential getters returned the wrong fields")
	}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		for _, value := range []any{c, *c} {
			if strings.Contains(fmt.Sprintf(format, value), "fixture-") {
				t.Fatalf("credential fields exposed by %s", format)
			}
		}
	}
}
