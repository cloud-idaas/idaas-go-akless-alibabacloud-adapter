package pam

import "github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/internal/credentialprovider"

// Keep the original -ldflags -X target for applications using the pam package.
var sdkVersion string

func init() { credentialprovider.SetSourceVersion(sdkVersion) }
