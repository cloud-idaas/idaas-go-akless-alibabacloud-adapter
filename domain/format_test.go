package domain

import (
	"fmt"
	"strings"
	"testing"
)

func TestCredentialFormattingOmitsSecrets(t *testing.T) {
	value := AlibabaCloudStsCredential{AccessKeyId: "fixture-id", AccessKeySecret: "fixture-secret", SecurityToken: "fixture-token"}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		for _, credential := range []interface{}{value, &value} {
			if strings.Contains(fmt.Sprintf(verb, credential), "fixture-") {
				t.Fatalf("credential fields visible with %s", verb)
			}
		}
	}
}
