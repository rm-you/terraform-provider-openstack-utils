package auth

import (
	"fmt"
	"maps"
	"os"
	"strings"

	gophercloudauth "github.com/gophercloud/gophercloud/v2/auth"
	"github.com/gophercloud/gophercloud/v2/openstack/config/clouds"
)

// envFallbacks are the auth settings that OS_* variables supply when the
// provider configuration does not set them. The first variable that is set
// wins. A clouds.yaml entry gets its fallbacks from clouds.WithEnvFallback
// instead, which reads the same variables.
var envFallbacks = []struct {
	key  string
	vars []string
}{
	{"auth_url", []string{"OS_AUTH_URL"}},
	{"username", []string{"OS_USERNAME"}},
	{"user_id", []string{"OS_USER_ID"}},
	{"password", []string{"OS_PASSWORD"}},
	{"token", []string{"OS_AUTH_TOKEN", "OS_TOKEN"}},
	{"project_id", []string{"OS_PROJECT_ID", "OS_TENANT_ID"}},
	{"project_name", []string{"OS_PROJECT_NAME", "OS_TENANT_NAME"}},
	{"domain_id", []string{"OS_DOMAIN_ID"}},
	{"domain_name", []string{"OS_DOMAIN_NAME"}},
	{"default_domain", []string{"OS_DEFAULT_DOMAIN"}},
	{"user_domain_id", []string{"OS_USER_DOMAIN_ID"}},
	{"user_domain_name", []string{"OS_USER_DOMAIN_NAME"}},
	{"project_domain_id", []string{"OS_PROJECT_DOMAIN_ID"}},
	{"project_domain_name", []string{"OS_PROJECT_DOMAIN_NAME"}},
	{"application_credential_id", []string{"OS_APPLICATION_CREDENTIAL_ID"}},
	{"application_credential_name", []string{"OS_APPLICATION_CREDENTIAL_NAME"}},
	{"application_credential_secret", []string{"OS_APPLICATION_CREDENTIAL_SECRET"}},
	{"system_scope", []string{"OS_SYSTEM_SCOPE"}},
	{"trust_id", []string{"OS_TRUST_ID"}},
	{"identity_provider", []string{"OS_IDENTITY_PROVIDER"}},
	{"protocol", []string{"OS_PROTOCOL"}},
	{"client_id", []string{"OS_CLIENT_ID"}},
	{"client_secret", []string{"OS_CLIENT_SECRET"}},
	{"access_token_endpoint", []string{"OS_ACCESS_TOKEN_ENDPOINT"}},
	{"access_token_type", []string{"OS_ACCESS_TOKEN_TYPE"}},
	{"discovery_endpoint", []string{"OS_DISCOVERY_ENDPOINT"}},
	{"openid_scope", []string{"OS_OPENID_SCOPE"}},
	{"oauth2_endpoint", []string{"OS_OAUTH2_ENDPOINT"}},
	{"oauth2_client_id", []string{"OS_OAUTH2_CLIENT_ID"}},
	{"redirect_host", []string{"OS_REDIRECT_HOST"}},
	{"redirect_port", []string{"OS_REDIRECT_PORT"}},
}

// loadCloud returns the cloud the provider authenticates against: the named
// clouds.yaml entry when Cloud is set, and otherwise a cloud built from the
// provider settings. A clouds.yaml entry also fills the region, TLS and
// auth_url settings that the provider configuration leaves unset.
func (c *Config) loadCloud() (clouds.Cloud, error) {
	if c.Cloud == "" {
		return c.cloudFromSettings(), nil
	}

	// Parse reads the OS_* fallbacks itself, because it applies the domain
	// fallbacks right after: a domain that comes from the environment has to
	// be in place by then, or domain_name and default_domain would fill a
	// setting that the environment also sets, and the request would name a
	// domain by both ID and name.
	//
	// The region selects the cloud's entry in the service catalog. TLS is
	// configured from the merged settings below, so the *tls.Config that Parse
	// builds is not used.
	opts := []clouds.ParseOption{clouds.WithCloudName(c.Cloud), clouds.WithEnvFallback()}
	if c.Region != "" {
		opts = append(opts, clouds.WithRegion(c.Region))
	}

	cloud, _, _, err := clouds.Parse(opts...)
	if err != nil {
		return clouds.Cloud{}, err
	}

	if c.Region == "" && cloud.RegionName != "" {
		c.Region = cloud.RegionName
	}

	if c.CACertFile == "" && cloud.CACertFile != "" {
		c.CACertFile = cloud.CACertFile
	}

	if c.ClientCertFile == "" && cloud.ClientCertFile != "" {
		c.ClientCertFile = cloud.ClientCertFile
	}

	if c.ClientKeyFile == "" && cloud.ClientKeyFile != "" {
		c.ClientKeyFile = cloud.ClientKeyFile
	}

	if c.Insecure == nil && cloud.Verify != nil {
		v := !*cloud.Verify
		c.Insecure = &v
	}

	if c.IdentityEndpoint == "" {
		c.IdentityEndpoint = authString(cloud.Auth, "auth_url")
	}

	return cloud, nil
}

// cloudFromSettings builds a cloud from the provider settings, for
// configurations that do not name a clouds.yaml entry.
func (c *Config) cloudFromSettings() clouds.Cloud {
	m := map[string]any{}
	for key, value := range map[string]string{
		"auth_url":                      c.IdentityEndpoint,
		"default_domain":                c.DefaultDomain,
		"domain_id":                     c.DomainID,
		"domain_name":                   c.DomainName,
		"password":                      c.Password,
		"project_domain_id":             c.ProjectDomainID,
		"project_domain_name":           c.ProjectDomainName,
		"project_id":                    c.TenantID,
		"project_name":                  c.TenantName,
		"token":                         c.Token,
		"user_domain_id":                c.UserDomainID,
		"user_domain_name":              c.UserDomainName,
		"username":                      c.Username,
		"user_id":                       c.UserID,
		"application_credential_id":     c.ApplicationCredentialID,
		"application_credential_name":   c.ApplicationCredentialName,
		"application_credential_secret": c.ApplicationCredentialSecret,
		"identity_provider":             c.IdentityProvider,
		"protocol":                      c.Protocol,
	} {
		if value != "" {
			m[key] = value
		}
	}

	if c.SystemScope {
		m["system_scope"] = "all"
	}

	return clouds.Cloud{
		Auth:     m,
		AuthType: gophercloudauth.AuthType(c.AuthType),
	}
}

// compatibleCloud makes Gophercloud's auth package authenticate with the
// settings the way gophercloud/utils did, so that existing configurations keep
// working:
//
//   - OS_* variables fill auth settings that are left unset.
//   - A token selects token authentication, even next to a password.
//   - For a project or an application credential, domain_id and domain_name
//     fill each unset user and project domain setting, and default_domain is
//     the last fallback for both.
//   - A trust wins over a project, a project over system scope, and system
//     scope over a domain. Without a project, domain_id or domain_name is the
//     domain scope.
//   - An auth_url that names the v2.0 API selects Identity v2.
//
// It also covers what gophercloud/utils did not support: OS_AUTH_TYPE sets an
// auth type that is left unset, the federated auth settings have OS_*
// fallbacks, and OAuth2 mTLS falls back to client_id for its client ID.
func compatibleCloud(cloud clouds.Cloud) clouds.Cloud {
	m := maps.Clone(cloud.Auth)
	if m == nil {
		m = map[string]any{}
	}

	for _, fallback := range envFallbacks {
		if authString(m, fallback.key) != "" {
			continue
		}

		for _, name := range fallback.vars {
			if value := os.Getenv(name); value != "" {
				m[fallback.key] = value

				break
			}
		}
	}

	// Fill the user and project domains now that the environment has been
	// read. A clouds.yaml entry already went through both steps in
	// clouds.Parse, in the same order, so for it this changes nothing.
	cloud.Auth = m
	cloud.NormalizeDomains()

	authType := cloud.AuthType
	if authType == "" {
		authType = gophercloudauth.AuthType(os.Getenv("OS_AUTH_TYPE"))
	}

	if authString(m, "token") != "" {
		switch authType {
		case "", gophercloudauth.AuthV3Password, gophercloudauth.AuthV3Token:
			authType = gophercloudauth.AuthV3Token
		case gophercloudauth.AuthPassword:
			authType = gophercloudauth.AuthToken
		case gophercloudauth.AuthV2Password:
			authType = gophercloudauth.AuthV2Token
		}
	}

	project := authString(m, "project_id") != "" || authString(m, "project_name") != ""
	appCredential := authString(m, "application_credential_id") != "" ||
		authString(m, "application_credential_name") != "" ||
		authString(m, "application_credential_secret") != ""

	switch {
	case authString(m, "trust_id") != "" && !appCredential:
		for _, key := range []string{"system_scope", "project_id", "project_name", "project_domain_id", "project_domain_name", "domain_id", "domain_name"} {
			delete(m, key)
		}
	case project || appCredential:
		setDomains(m)
		delete(m, "system_scope")
	case authString(m, "system_scope") != "":
		// gophercloud/utils took any value as a request for system scope.
		m["system_scope"] = "all"

		delete(m, "domain_id")
		delete(m, "domain_name")
	}

	for _, key := range []string{"default_domain", "default_domain_id", "default_domain_name"} {
		delete(m, key)
	}

	if authType == gophercloudauth.AuthV3OAuth2MTLSClientCredential && authString(m, "oauth2_client_id") == "" {
		if clientID := authString(m, "client_id"); clientID != "" {
			m["oauth2_client_id"] = clientID
		}
	}

	if cloud.IdentityAPIVersion == "" {
		cloud.IdentityAPIVersion = os.Getenv("OS_IDENTITY_API_VERSION")
	}

	if cloud.IdentityAPIVersion == "" && authType == "" && strings.Contains(authString(m, "auth_url"), "v2.0") {
		cloud.IdentityAPIVersion = "2.0"
	}

	// Identity v2 has no token type of its own to fall back to when the auth
	// type is unset, so name it here.
	if authType == "" && (cloud.IdentityAPIVersion == "2" || cloud.IdentityAPIVersion == "2.0") && authString(m, "token") != "" {
		authType = gophercloudauth.AuthV2Token
	}

	cloud.AuthType = authType

	return cloud
}

// setDomains moves domain_id and domain_name into each unset user and project
// domain setting, then falls back to default_domain, as gophercloud/utils did.
func setDomains(m map[string]any) {
	for _, generic := range []struct{ key, user, project string }{
		{"domain_id", "user_domain_id", "project_domain_id"},
		{"domain_name", "user_domain_name", "project_domain_name"},
	} {
		value := authString(m, generic.key)
		if value == "" {
			continue
		}

		for _, key := range []string{generic.user, generic.project} {
			if authString(m, key) == "" {
				m[key] = value
			}
		}

		delete(m, generic.key)
	}

	defaultDomain := authString(m, "default_domain")
	if defaultDomain == "" {
		return
	}

	if authString(m, "user_domain_id") == "" && authString(m, "user_domain_name") == "" {
		m["user_domain_id"] = defaultDomain
	}

	if authString(m, "project_domain_id") == "" && authString(m, "project_domain_name") == "" {
		m["project_domain_id"] = defaultDomain
	}
}

func authString(m map[string]any, key string) string {
	if value, ok := m[key]; ok && value != nil {
		return fmt.Sprint(value)
	}

	return ""
}

// isWebSSO reports whether the cloud authenticates through a browser.
func isWebSSO(cloud clouds.Cloud) bool {
	return cloud.AuthType == gophercloudauth.AuthV3WebSSO
}
