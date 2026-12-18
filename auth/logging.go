package auth

import (
	"encoding/json"

	osClient "github.com/gophercloud/utils/v2/client"
)

// defaultTokenCacheNamespace names the cached browser login of a provider
// that is configured without a clouds.yaml entry.
const defaultTokenCacheNamespace = "terraform"

// sensitiveFields are the top-level members of an OAuth 2.0 or OpenID Connect
// token response, which the OIDC and OAuth2 mTLS authentication plugins
// receive from the identity provider, that must not reach the debug log.
var sensitiveFields = []string{
	"access_token",
	"id_token",
	"refresh_token",
	"client_secret",
}

// formatJSON formats a request or response body for the debug log. On top of
// the OpenStack credentials that Gophercloud's formatter masks, it masks the
// tokens an identity provider returns.
func formatJSON(raw []byte) (string, error) {
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		return osClient.FormatJSON(raw)
	}

	masked := false

	for _, field := range sensitiveFields {
		if _, ok := data[field]; ok {
			data[field] = "***"
			masked = true
		}
	}

	if !masked {
		return osClient.FormatJSON(raw)
	}

	redacted, err := json.Marshal(data)
	if err != nil {
		// Never fall back to the unmasked body.
		return "", err
	}

	return osClient.FormatJSON(redacted)
}
