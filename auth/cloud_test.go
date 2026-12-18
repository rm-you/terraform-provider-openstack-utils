package auth_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	gophercloudauth "github.com/gophercloud/gophercloud/v2/auth"
	"github.com/gophercloud/gophercloud/v2/auth/tokencache"
	"github.com/terraform-provider-openstack/utils/v2/auth"
	"github.com/terraform-provider-openstack/utils/v2/mutexkv"
)

// osVars are the variables the auth code reads. Each test starts with all of
// them unset, so that the environment of the machine running the tests cannot
// leak in.
var osVars = []string{
	"OS_CLOUD", "OS_CLIENT_CONFIG_FILE", "OS_REGION_NAME", "OS_INTERFACE",
	"OS_AUTH_TYPE", "OS_IDENTITY_API_VERSION", "OS_AUTH_URL", "OS_USERNAME",
	"OS_USER_ID", "OS_PASSWORD", "OS_AUTH_TOKEN", "OS_TOKEN", "OS_PROJECT_ID",
	"OS_TENANT_ID", "OS_PROJECT_NAME", "OS_TENANT_NAME", "OS_DOMAIN_ID",
	"OS_DOMAIN_NAME", "OS_DEFAULT_DOMAIN", "OS_USER_DOMAIN_ID",
	"OS_USER_DOMAIN_NAME", "OS_PROJECT_DOMAIN_ID", "OS_PROJECT_DOMAIN_NAME",
	"OS_APPLICATION_CREDENTIAL_ID", "OS_APPLICATION_CREDENTIAL_NAME",
	"OS_APPLICATION_CREDENTIAL_SECRET", "OS_SYSTEM_SCOPE", "OS_TRUST_ID",
	"OS_IDENTITY_PROVIDER", "OS_PROTOCOL", "OS_CLIENT_ID", "OS_CLIENT_SECRET",
	"OS_ACCESS_TOKEN_ENDPOINT", "OS_ACCESS_TOKEN_TYPE", "OS_DISCOVERY_ENDPOINT",
	"OS_OPENID_SCOPE", "OS_OAUTH2_ENDPOINT", "OS_OAUTH2_CLIENT_ID",
	"OS_REDIRECT_HOST", "OS_REDIRECT_PORT", "OS_CACERT", "OS_CERT", "OS_KEY",
	"OS_INSECURE", "OS_DEBUG",
}

func cleanEnv(t *testing.T) {
	t.Helper()

	for _, name := range osVars {
		// t.Setenv restores the variable after the test.
		t.Setenv(name, "")

		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}

	// Keep clouds.Parse away from the clouds.yaml of the machine.
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Chdir(dir)
}

// keystone is a fake Identity v3 service. It records the token requests it
// receives and answers each with a token whose catalog has the given
// endpoints.
type keystone struct {
	*httptest.Server

	mu       sync.Mutex
	requests []map[string]any
	headers  []http.Header
	// validated are the tokens the service was asked to validate.
	validated []string
	// idpClient and idpSecret are the client credentials the identity
	// provider's token endpoint received, and federated the bearer tokens
	// presented to the federation endpoint.
	idpClient, idpSecret string
	federated            []string
}

// catalog is the service catalog of the issued token. BASE is the URL of the
// fake service, which also answers the version discovery requests that
// Gophercloud sends to an endpoint before using it.
const catalog = `[
  {"type": "compute", "name": "nova", "endpoints": [
    {"interface": "public", "region": "RegionOne", "region_id": "RegionOne", "url": "BASE/compute/v2.1"},
    {"interface": "internal", "region": "RegionOne", "region_id": "RegionOne", "url": "BASE/compute-internal/v2.1"},
    {"interface": "public", "region": "RegionTwo", "region_id": "RegionTwo", "url": "BASE/compute2/v2.1"}
  ]},
  {"type": "network", "name": "neutron", "endpoints": [
    {"interface": "public", "region": "RegionOne", "region_id": "RegionOne", "url": "BASE/network"}
  ]},
  {"type": "volumev3", "name": "cinderv3", "endpoints": [
    {"interface": "public", "region": "RegionOne", "region_id": "RegionOne", "url": "BASE/volumev3/v3"}
  ]},
  {"type": "block-storage", "name": "cinder", "endpoints": [
    {"interface": "public", "region": "RegionOne", "region_id": "RegionOne", "url": "BASE/block-storage/v3"}
  ]}
]`

func newKeystone(t *testing.T) *keystone {
	t.Helper()

	k := &keystone{}
	mux := http.NewServeMux()
	mux.HandleFunc("/v3/auth/tokens", func(w http.ResponseWriter, r *http.Request) {
		token := "issued-token"

		if r.Method == http.MethodGet {
			// A token being validated.
			token = r.Header.Get("X-Subject-Token")

			k.mu.Lock()
			k.validated = append(k.validated, token)
			k.mu.Unlock()
		} else {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read token request: %v", err)
			}

			var request map[string]any
			if err := json.Unmarshal(body, &request); err != nil {
				t.Errorf("token request is not JSON: %v", err)
			}

			k.mu.Lock()
			k.requests = append(k.requests, request)
			k.headers = append(k.headers, r.Header.Clone())
			k.mu.Unlock()
		}

		w.Header().Set("X-Subject-Token", token)
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
		}

		_, _ = io.WriteString(w, `{"token": {
		  "expires_at": "2099-01-01T00:00:00.000000Z",
		  "issued_at": "2026-01-01T00:00:00.000000Z",
		  "methods": ["password"],
		  "user": {"id": "u1", "name": "alice", "domain": {"id": "default", "name": "Default"}},
		  "project": {"id": "p1", "name": "demo", "domain": {"id": "default", "name": "Default"}},
		  "roles": [{"id": "r1", "name": "member"}],
		  "catalog": `+strings.ReplaceAll(catalog, "BASE", k.URL)+`}}`)
	})
	// An identity provider's token endpoint and the federation endpoint that
	// exchanges its access token for an unscoped token.
	mux.HandleFunc("/idp/token", func(w http.ResponseWriter, r *http.Request) {
		k.mu.Lock()
		k.idpClient, k.idpSecret, _ = r.BasicAuth()
		k.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token": "idp-access-token", "token_type": "Bearer"}`)
	})
	mux.HandleFunc("/v3/OS-FEDERATION/identity_providers/idp/protocols/openid/auth", func(w http.ResponseWriter, r *http.Request) {
		k.mu.Lock()
		k.federated = append(k.federated, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		k.mu.Unlock()

		w.Header().Set("X-Subject-Token", "unscoped-token")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"token": {
		  "expires_at": "2099-01-01T00:00:00.000000Z",
		  "issued_at": "2026-01-01T00:00:00.000000Z",
		  "methods": ["openid"],
		  "user": {"id": "u1", "name": "alice", "domain": {"id": "federated", "name": "Federated"}}}}`)
	})
	// The version documents of the services whose endpoints Gophercloud
	// checks before use.
	for path, version := range map[string]string{
		"/network/":       "v2.0",
		"/volumev3/":      "v3.0",
		"/block-storage/": "v3.0",
	} {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"versions": [{"id": "`+version+`", "status": "CURRENT", "links": [{"rel": "self", "href": "`+k.URL+path+`"}]}]}`)
		})
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{}`)
	})

	k.Server = httptest.NewServer(mux)
	t.Cleanup(k.Close)

	return k
}

func (k *keystone) authURL() string {
	return k.URL + "/v3"
}

// request returns the one token request the service received.
func (k *keystone) request(t *testing.T) map[string]any {
	t.Helper()

	k.mu.Lock()
	defer k.mu.Unlock()

	if len(k.requests) != 1 {
		t.Fatalf("expected 1 token request, got %d", len(k.requests))
	}

	return k.requests[0]
}

// get returns the value at a dotted path of a decoded JSON object, or nil.
func get(m map[string]any, path string) any {
	var current any = m
	for _, key := range strings.Split(path, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil
		}

		current = object[key]
	}

	return current
}

func check(t *testing.T, request map[string]any, path string, want any) {
	t.Helper()

	got := get(request, path)
	if list, ok := got.([]any); ok && len(list) == 1 {
		got = list[0]
	}

	if got != want {
		t.Errorf("%s: expected %v, got %v", path, want, got)
	}
}

func writeClouds(t *testing.T, content string) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "clouds.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write clouds.yaml: %v", err)
	}

	t.Setenv("OS_CLIENT_CONFIG_FILE", path)
}

func load(t *testing.T, cfg *auth.Config) {
	t.Helper()

	cfg.MutexKV = mutexkv.NewMutexKV()
	if err := cfg.LoadAndValidate(context.Background()); err != nil {
		t.Fatalf("LoadAndValidate: %v", err)
	}
}

func TestPasswordFromSettings(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	cfg := &auth.Config{
		IdentityEndpoint: k.authURL(),
		Username:         "alice",
		Password:         "secret",
		TenantName:       "demo",
		DomainName:       "Default",
	}
	load(t, cfg)

	request := k.request(t)
	check(t, request, "auth.identity.methods", "password")
	check(t, request, "auth.identity.password.user.name", "alice")
	check(t, request, "auth.identity.password.user.password", "secret")
	// domain_name fills the user and the project domain.
	check(t, request, "auth.identity.password.user.domain.name", "Default")
	check(t, request, "auth.scope.project.name", "demo")
	check(t, request, "auth.scope.project.domain.name", "Default")

	if cfg.OsClient.Token() != "issued-token" {
		t.Errorf("expected the issued token, got %q", cfg.OsClient.Token())
	}
}

func TestDefaultDomainFromSettings(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	load(t, &auth.Config{
		IdentityEndpoint: k.authURL(),
		Username:         "alice",
		Password:         "secret",
		TenantName:       "demo",
		DefaultDomain:    "default",
	})

	request := k.request(t)
	check(t, request, "auth.identity.password.user.domain.id", "default")
	check(t, request, "auth.scope.project.domain.id", "default")
}

func TestTokenWinsOverPassword(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	load(t, &auth.Config{
		IdentityEndpoint: k.authURL(),
		Username:         "alice",
		Password:         "secret",
		Token:            "existing-token",
		TenantID:         "p1",
	})

	request := k.request(t)
	check(t, request, "auth.identity.methods", "token")
	check(t, request, "auth.identity.token.id", "existing-token")
	check(t, request, "auth.scope.project.id", "p1")

	if get(request, "auth.identity.password") != nil {
		t.Errorf("a token request must not carry the password")
	}
}

func TestApplicationCredentialFromSettings(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	// A project left over in the environment must not scope the request.
	t.Setenv("OS_PROJECT_ID", "p1")

	load(t, &auth.Config{
		IdentityEndpoint:            k.authURL(),
		ApplicationCredentialID:     "ac1",
		ApplicationCredentialSecret: "ac-secret",
	})

	request := k.request(t)
	check(t, request, "auth.identity.methods", "application_credential")
	check(t, request, "auth.identity.application_credential.id", "ac1")
	check(t, request, "auth.identity.application_credential.secret", "ac-secret")

	if get(request, "auth.scope") != nil {
		t.Errorf("an application credential request must not carry a scope, got %v", get(request, "auth.scope"))
	}
}

func TestSystemScopeFromSettings(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	load(t, &auth.Config{
		IdentityEndpoint: k.authURL(),
		Username:         "admin",
		Password:         "secret",
		UserDomainName:   "Default",
		SystemScope:      true,
	})

	request := k.request(t)
	check(t, request, "auth.scope.system.all", true)
}

func TestProjectWinsOverSystemScope(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	load(t, &auth.Config{
		IdentityEndpoint: k.authURL(),
		Username:         "admin",
		Password:         "secret",
		UserDomainName:   "Default",
		TenantID:         "p1",
		SystemScope:      true,
	})

	request := k.request(t)
	check(t, request, "auth.scope.project.id", "p1")

	if get(request, "auth.scope.system") != nil {
		t.Errorf("a project-scoped request must not ask for system scope")
	}
}

func TestDomainScopeFromSettings(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	load(t, &auth.Config{
		IdentityEndpoint: k.authURL(),
		Username:         "admin",
		Password:         "secret",
		DomainName:       "Default",
	})

	request := k.request(t)
	check(t, request, "auth.scope.domain.name", "Default")
	check(t, request, "auth.identity.password.user.domain.name", "Default")
}

func TestEnvironmentFillsSettings(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	// The provider has no trust_id setting; gophercloud/utils read it from
	// the environment.
	t.Setenv("OS_TRUST_ID", "t1")

	load(t, &auth.Config{
		IdentityEndpoint: k.authURL(),
		Username:         "alice",
		Password:         "secret",
		UserDomainName:   "Default",
		TenantName:       "demo",
	})

	request := k.request(t)
	check(t, request, "auth.scope.OS-TRUST:trust.id", "t1")

	if get(request, "auth.scope.project") != nil {
		t.Errorf("a trust-scoped request must not carry a project")
	}
}

func TestCloudsYAML(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	writeClouds(t, `
clouds:
  foo:
    auth:
      auth_url: `+k.authURL()+`
      username: alice
      project_name: demo
      domain_name: Default
    region_name: RegionTwo
    verify: false
`)
	// The password is not in clouds.yaml.
	t.Setenv("OS_PASSWORD", "from-env")

	cfg := &auth.Config{Cloud: "foo"}
	load(t, cfg)

	request := k.request(t)
	check(t, request, "auth.identity.password.user.name", "alice")
	check(t, request, "auth.identity.password.user.password", "from-env")
	check(t, request, "auth.identity.password.user.domain.name", "Default")
	check(t, request, "auth.scope.project.name", "demo")
	check(t, request, "auth.scope.project.domain.name", "Default")

	if cfg.IdentityEndpoint != k.authURL() {
		t.Errorf("expected auth_url from clouds.yaml, got %q", cfg.IdentityEndpoint)
	}

	if cfg.Region != "RegionTwo" {
		t.Errorf("expected the region from clouds.yaml, got %q", cfg.Region)
	}

	if cfg.Insecure == nil || !*cfg.Insecure {
		t.Errorf("expected verify: false to set Insecure")
	}

	client, err := cfg.ComputeV2Client(context.Background(), "")
	if err != nil {
		t.Fatalf("ComputeV2Client: %v", err)
	}

	if want := k.URL + "/compute2/v2.1/"; client.Endpoint != want {
		t.Errorf("expected endpoint %q, got %q", want, client.Endpoint)
	}
}

// An openrc sourced next to a clouds.yaml entry: a domain set in the
// environment is used as it is, and the generic settings of the entry fill
// only what is still unset. No domain may be named by both ID and name.
func TestCloudsYAMLDomainsFromEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name    string
		setting string
		env     map[string]string
		want    map[string]any
	}{
		{
			name:    "default_domain next to domain names",
			setting: "default_domain: default",
			env:     map[string]string{"OS_USER_DOMAIN_NAME": "Users", "OS_PROJECT_DOMAIN_NAME": "Projects"},
			want: map[string]any{
				"auth.identity.password.user.domain.name": "Users",
				"auth.identity.password.user.domain.id":   nil,
				"auth.scope.project.domain.name":          "Projects",
				"auth.scope.project.domain.id":            nil,
			},
		},
		{
			name:    "default_domain next to one domain name",
			setting: "default_domain: default",
			env:     map[string]string{"OS_USER_DOMAIN_NAME": "Users"},
			want: map[string]any{
				"auth.identity.password.user.domain.name": "Users",
				"auth.identity.password.user.domain.id":   nil,
				"auth.scope.project.domain.id":            "default",
				"auth.scope.project.domain.name":          nil,
			},
		},
		{
			name:    "domain_name next to a user domain ID",
			setting: "domain_name: Corp",
			env:     map[string]string{"OS_USER_DOMAIN_ID": "users-id"},
			want: map[string]any{
				"auth.identity.password.user.domain.id":   "users-id",
				"auth.identity.password.user.domain.name": nil,
				"auth.scope.project.domain.name":          "Corp",
				"auth.scope.project.domain.id":            nil,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cleanEnv(t)
			k := newKeystone(t)

			writeClouds(t, `
clouds:
  foo:
    auth:
      auth_url: `+k.authURL()+`
      username: alice
      password: secret
      project_name: demo
      `+tc.setting+`
`)

			for name, value := range tc.env {
				t.Setenv(name, value)
			}

			load(t, &auth.Config{Cloud: "foo"})

			request := k.request(t)
			for path, want := range tc.want {
				check(t, request, path, want)
			}
		})
	}
}

// default_domain without a project sets the user's domain and asks for no
// scope.
func TestCloudsYAMLDefaultDomainWithoutProject(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	writeClouds(t, `
clouds:
  foo:
    auth:
      auth_url: `+k.authURL()+`
      username: alice
      password: secret
      default_domain: default
`)

	load(t, &auth.Config{Cloud: "foo"})

	request := k.request(t)
	check(t, request, "auth.identity.password.user.domain.id", "default")
	check(t, request, "auth.identity.password.user.domain.name", nil)

	if scope := get(request, "auth.scope"); scope != nil {
		t.Errorf("expected an unscoped request, got scope %v", scope)
	}
}

// An OIDC client credentials entry takes its client ID and secret from the
// environment when clouds.yaml leaves them out.
func TestCloudsYAMLOIDCClientFromEnvironment(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	writeClouds(t, `
clouds:
  foo:
    auth_type: v3oidcclientcredentials
    auth:
      auth_url: `+k.authURL()+`
      identity_provider: idp
      protocol: openid
      access_token_endpoint: `+k.URL+`/idp/token
      project_name: demo
      project_domain_name: Projects
`)
	t.Setenv("OS_CLIENT_ID", "terraform")
	t.Setenv("OS_CLIENT_SECRET", "from-env")

	load(t, &auth.Config{Cloud: "foo"})

	if k.idpClient != "terraform" || k.idpSecret != "from-env" {
		t.Errorf("expected the client credentials from the environment, got %q and %q", k.idpClient, k.idpSecret)
	}

	if len(k.federated) != 1 || k.federated[0] != "idp-access-token" {
		t.Errorf("expected one federation request with the access token, got %v", k.federated)
	}

	request := k.request(t)
	check(t, request, "auth.identity.methods", "token")
	check(t, request, "auth.identity.token.id", "unscoped-token")
	check(t, request, "auth.scope.project.name", "demo")
	check(t, request, "auth.scope.project.domain.name", "Projects")
}

func TestCloudsYAMLToken(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	writeClouds(t, `
clouds:
  foo:
    auth_type: v3token
    auth:
      auth_url: `+k.authURL()+`
      token: existing-token
      project_id: p1
`)

	load(t, &auth.Config{Cloud: "foo"})

	request := k.request(t)
	check(t, request, "auth.identity.methods", "token")
	check(t, request, "auth.identity.token.id", "existing-token")
	check(t, request, "auth.scope.project.id", "p1")
}

func TestUnknownCloud(t *testing.T) {
	cleanEnv(t)
	writeClouds(t, "clouds:\n  foo:\n    auth:\n      auth_url: https://keystone.example/v3\n")

	cfg := &auth.Config{Cloud: "bar", MutexKV: mutexkv.NewMutexKV()}
	if err := cfg.LoadAndValidate(context.Background()); err == nil {
		t.Fatal("expected an error for a cloud that is not in clouds.yaml")
	}
}

func TestMissingAuthURL(t *testing.T) {
	cleanEnv(t)

	cfg := &auth.Config{Username: "alice", MutexKV: mutexkv.NewMutexKV()}
	if err := cfg.LoadAndValidate(context.Background()); err == nil {
		t.Fatal("expected an error without auth_url and cloud")
	}
}

func TestDelayedAuth(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	cfg := &auth.Config{
		IdentityEndpoint: k.authURL(),
		Username:         "alice",
		Password:         "secret",
		UserDomainName:   "Default",
		TenantID:         "p1",
		Region:           "RegionOne",
		DelayedAuth:      true,
	}
	load(t, cfg)

	k.mu.Lock()
	requests := len(k.requests)
	k.mu.Unlock()

	if requests != 0 {
		t.Fatalf("expected no token request before the first client, got %d", requests)
	}

	for range 2 {
		if _, err := cfg.ComputeV2Client(context.Background(), ""); err != nil {
			t.Fatalf("ComputeV2Client: %v", err)
		}
	}

	// The provider authenticates once, however many clients it builds.
	k.request(t)
}

func TestEndpoints(t *testing.T) {
	for _, delayed := range []bool{false, true} {
		name := "immediate"
		if delayed {
			name = "delayed"
		}

		t.Run(name, func(t *testing.T) {
			cleanEnv(t)
			k := newKeystone(t)
			ctx := context.Background()

			cfg := &auth.Config{
				IdentityEndpoint: k.authURL(),
				Username:         "alice",
				Password:         "secret",
				UserDomainName:   "Default",
				TenantID:         "p1",
				Region:           "RegionOne",
				DelayedAuth:      delayed,
				EndpointOverrides: map[string]any{
					"network": "https://network.override/v2.0/",
				},
			}
			load(t, cfg)

			compute, err := cfg.ComputeV2Client(ctx, "")
			if err != nil {
				t.Fatalf("ComputeV2Client: %v", err)
			}

			if want := k.URL + "/compute/v2.1/"; compute.Endpoint != want {
				t.Errorf("compute: expected %q, got %q", want, compute.Endpoint)
			}

			// A region on the resource wins over the provider's.
			compute, err = cfg.ComputeV2Client(ctx, "RegionTwo")
			if err != nil {
				t.Fatalf("ComputeV2Client: %v", err)
			}

			if want := k.URL + "/compute2/v2.1/"; compute.Endpoint != want {
				t.Errorf("compute in RegionTwo: expected %q, got %q", want, compute.Endpoint)
			}

			// An override that is a URL replaces the catalog's endpoint.
			network, err := cfg.NetworkingV2Client(ctx, "")
			if err != nil {
				t.Fatalf("NetworkingV2Client: %v", err)
			}

			if !strings.HasPrefix(network.Endpoint, "https://network.override/v2.0/") {
				t.Errorf("network: expected the override, got %q", network.Endpoint)
			}

			volume, err := cfg.BlockStorageV3Client(ctx, "")
			if err != nil {
				t.Fatalf("BlockStorageV3Client: %v", err)
			}

			if want := k.URL + "/volumev3/v3/"; volume.Endpoint != want {
				t.Errorf("volumev3: expected %q, got %q", want, volume.Endpoint)
			}

			// An override that names another service type selects that catalog
			// entry. Only the locator that delayed authentication installs
			// tries the types in order; Gophercloud's own takes the first
			// catalog entry of any of them.
			cfg.EndpointOverrides["volumev3"] = "block-storage"

			volume, err = cfg.BlockStorageV3Client(ctx, "")
			if err != nil {
				t.Fatalf("BlockStorageV3Client: %v", err)
			}

			want := k.URL + "/volumev3/v3/"
			if delayed {
				want = k.URL + "/block-storage/v3/"
			}

			if volume.Endpoint != want {
				t.Errorf("volumev3 with an alias override: expected %q, got %q", want, volume.Endpoint)
			}

			// A service that is in neither the catalog nor the overrides.
			_, err = cfg.DNSV2Client(ctx, "")
			if _, ok := err.(*gophercloud.ErrEndpointNotFound); !ok {
				t.Errorf("dns: expected ErrEndpointNotFound, got %v", err)
			}
		})
	}
}

func TestInternalEndpointType(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	cfg := &auth.Config{
		IdentityEndpoint: k.authURL(),
		Username:         "alice",
		Password:         "secret",
		UserDomainName:   "Default",
		TenantID:         "p1",
		Region:           "RegionOne",
		EndpointType:     "internalURL",
	}
	load(t, cfg)

	compute, err := cfg.ComputeV2Client(context.Background(), "")
	if err != nil {
		t.Fatalf("ComputeV2Client: %v", err)
	}

	if want := k.URL + "/compute-internal/v2.1/"; compute.Endpoint != want {
		t.Errorf("expected %q, got %q", want, compute.Endpoint)
	}
}

func TestUserAgentAndNoCacheHeader(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	load(t, &auth.Config{
		IdentityEndpoint: k.authURL(),
		Username:         "alice",
		Password:         "secret",
		UserDomainName:   "Default",
		TenantID:         "p1",
		TerraformVersion: "1.2.3",
	})

	k.request(t)

	headers := k.headers[0]
	if !strings.Contains(headers.Get("User-Agent"), "HashiCorp Terraform/1.2.3") {
		t.Errorf("unexpected User-Agent %q", headers.Get("User-Agent"))
	}

	if headers.Get("Cache-Control") != "no-cache" {
		t.Errorf("expected Cache-Control: no-cache, got %q", headers.Get("Cache-Control"))
	}
}

// memoryCache is a token cache that lives as long as the test.
type memoryCache struct {
	mu     sync.Mutex
	values map[string]string
}

func (c *memoryCache) Get(key string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.values[key], nil
}

func (c *memoryCache) Set(key, value string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.values == nil {
		c.values = map[string]string{}
	}

	c.values[key] = value

	return nil
}

func (c *memoryCache) Delete(key string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.values, key)

	return nil
}

// TestWebSSOUsesCachedToken checks that a browser login cached by an earlier
// run is reused: the provider validates the cached unscoped token and scopes
// it, and never opens a browser.
func TestWebSSOUsesCachedToken(t *testing.T) {
	for _, test := range []struct {
		name      string
		namespace string
		cloud     bool
		// expected is the namespace the token is cached under.
		expected string
	}{
		{name: "settings", expected: "terraform"},
		{name: "settings with a namespace", namespace: "work", expected: "work"},
		{name: "clouds.yaml", cloud: true, expected: "foo"},
		{name: "clouds.yaml with a namespace", cloud: true, namespace: "work", expected: "work"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cleanEnv(t)
			k := newKeystone(t)

			cache := &memoryCache{}
			endpoint := k.authURL() + "/"
			key := gophercloudauth.WebSSOCacheKey(endpoint, &gophercloudauth.V3WebSSOOpts{
				IdentityProviderName: "idp",
				Protocol:             "openid",
				CacheNamespace:       test.expected,
			})
			tokencache.Persist(cache, key, endpoint, "cached-unscoped-token", time.Now().Add(time.Hour))

			cfg := &auth.Config{
				TokenCache:          cache,
				TokenCacheNamespace: test.namespace,
			}

			if test.cloud {
				writeClouds(t, `
clouds:
  foo:
    auth_type: v3websso
    auth:
      auth_url: `+k.authURL()+`
      identity_provider: idp
      protocol: openid
      project_id: p1
`)

				cfg.Cloud = "foo"
			} else {
				cfg.IdentityEndpoint = k.authURL()
				cfg.AuthType = "v3websso"
				cfg.IdentityProvider = "idp"
				cfg.Protocol = "openid"
				cfg.TenantID = "p1"
			}

			load(t, cfg)

			if len(k.validated) != 1 || k.validated[0] != "cached-unscoped-token" {
				t.Errorf("expected the cached token to be validated, got %v", k.validated)
			}

			request := k.request(t)
			check(t, request, "auth.identity.methods", "token")
			check(t, request, "auth.identity.token.id", "cached-unscoped-token")
			check(t, request, "auth.scope.project.id", "p1")

			if cfg.OsClient.Token() != "issued-token" {
				t.Errorf("expected the scoped token, got %q", cfg.OsClient.Token())
			}
		})
	}
}

// TestWebSSOSettingsFromEnvironment checks that the browser login reads its
// settings from the environment when the provider configuration does not
// have them. An unusable redirect port makes the login fail before it opens a
// browser.
func TestWebSSOSettingsFromEnvironment(t *testing.T) {
	cleanEnv(t)
	k := newKeystone(t)

	t.Setenv("OS_AUTH_TYPE", "v3websso")
	t.Setenv("OS_IDENTITY_PROVIDER", "idp")
	t.Setenv("OS_PROTOCOL", "openid")
	t.Setenv("OS_REDIRECT_PORT", "not-a-port")

	cfg := &auth.Config{
		IdentityEndpoint: k.authURL(),
		TenantID:         "p1",
		MutexKV:          mutexkv.NewMutexKV(),
	}

	err := cfg.LoadAndValidate(context.Background())
	if err == nil || !strings.Contains(err.Error(), "redirect_port") {
		t.Fatalf("expected the redirect_port error, got %v", err)
	}

	if len(k.validated) != 0 || len(k.requests) != 0 {
		t.Errorf("expected no request to the identity service, got %v and %v", k.validated, k.requests)
	}
}
