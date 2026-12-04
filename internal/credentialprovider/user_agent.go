package credentialprovider

import "github.com/cloud-idaas/idaas-go-core-sdk/config"

const adapterModulePath = "github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter"

// Source builds may stamp this value with -ldflags -X. Installed consumers use
// this adapter's own module version, independently of the Core SDK version.
var sdkVersion = "0.0.0-dev"

// SetSourceVersion is called during package initialization for legacy linker stamps.
func SetSourceVersion(version string) {
	if version != "" {
		sdkVersion = version
	}
}

// WithUserAgentConfiguration configures only User-Agent diagnostic metadata.
// Timeout and TLS settings retain their separate options. The constructor
// validates and snapshots the resulting header, including the hostname switch.
// Convenience factories inherit these settings from the initialized Core factory.
func WithUserAgentConfiguration(h *config.HttpConfiguration) CredentialsProviderOption {
	return func(c *credentialsProviderConfig) {
		c.userAgentConfiguration = h
	}
}
