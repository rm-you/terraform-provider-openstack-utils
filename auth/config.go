package auth

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"

	"github.com/gophercloud/gophercloud/v2"
	gophercloudauth "github.com/gophercloud/gophercloud/v2/auth"
	"github.com/gophercloud/gophercloud/v2/auth/tokencache"
	"github.com/gophercloud/gophercloud/v2/openstack"
	"github.com/gophercloud/gophercloud/v2/openstack/objectstorage/v1/swauth"
	osClient "github.com/gophercloud/utils/v2/client"
	"github.com/terraform-provider-openstack/utils/v2/mutexkv"
)

type Config struct {
	CACertFile                  string
	ClientCertFile              string
	ClientKeyFile               string
	Cloud                       string
	DefaultDomain               string
	DomainID                    string
	DomainName                  string
	EndpointOverrides           map[string]interface{}
	EndpointType                string
	IdentityEndpoint            string
	Insecure                    *bool
	Password                    string
	ProjectDomainName           string
	ProjectDomainID             string
	Region                      string
	Swauth                      bool
	TenantID                    string
	TenantName                  string
	Token                       string
	UserDomainName              string
	UserDomainID                string
	Username                    string
	UserID                      string
	ApplicationCredentialID     string
	ApplicationCredentialName   string
	ApplicationCredentialSecret string
	UseOctavia                  bool
	MaxRetries                  int
	DisableNoCacheHeader        bool
	Context                     context.Context

	// AuthType is the authentication plugin, as auth_type in clouds.yaml
	// (for example "v3websso"). It is used when Cloud is empty; a clouds.yaml
	// entry names its own. When neither names one, the credentials decide.
	AuthType string
	// IdentityProvider and Protocol are the federation settings of the
	// federated authentication plugins. They are used when Cloud is empty.
	IdentityProvider string
	Protocol         string
	// SystemScope requests a system-scoped token. It is used when Cloud is
	// empty.
	SystemScope bool
	// TokenCache stores the unscoped token of a browser (v3websso) login, so
	// that later runs do not open the browser again until it expires. No
	// token is stored when it is nil.
	TokenCache tokencache.Cache
	// TokenCacheNamespace tells apart the browser logins that share a token
	// cache. It defaults to the cloud name.
	TokenCacheNamespace string

	DelayedAuth bool
	AllowReauth bool
	OsClient    *gophercloud.ProviderClient
	// AuthOpts is what the provider authenticates with. LoadAndValidate
	// sets it.
	AuthOpts      gophercloudauth.Authenticator
	authenticated bool
	authFailed    error
	swClient      *gophercloud.ServiceClient
	swAuthFailed  error

	TerraformVersion string
	SDKVersion       string
	EnableLogger     bool

	*mutexkv.MutexKV
}

// LoadAndValidate performs the authentication and initial configuration
// of an OpenStack Provider Client. This sets up the HTTP client and
// authenticates to an OpenStack cloud.
//
// Individual Service Clients are created later in this file.
func (c *Config) LoadAndValidate(ctx context.Context) error {
	// Make sure at least one of auth_url or cloud was specified.
	if c.IdentityEndpoint == "" && c.Cloud == "" {
		return fmt.Errorf("One of 'auth_url' or 'cloud' must be specified")
	}

	validEndpoint := false
	validEndpoints := []string{
		"internal", "internalURL",
		"admin", "adminURL",
		"public", "publicURL",
		"",
	}

	for _, endpoint := range validEndpoints {
		if c.EndpointType == endpoint {
			validEndpoint = true
		}
	}

	if !validEndpoint {
		return fmt.Errorf("Invalid endpoint type provided")
	}

	if c.MaxRetries < 0 {
		return fmt.Errorf("max_retries should be a positive value")
	}

	cloud, err := c.loadCloud()
	if err != nil {
		return err
	}

	cloud = compatibleCloud(cloud)

	if c.IdentityEndpoint == "" {
		c.IdentityEndpoint = authString(cloud.Auth, "auth_url")
	}

	config, err := PrepareTLSConfig(c.CACertFile, c.ClientCertFile, c.ClientKeyFile, c.Insecure)
	if err != nil {
		return err
	}

	log.Printf("[DEBUG] OpenStack allowReauth: %t", c.AllowReauth)

	// The generic password and token types discover the Identity API version
	// while the auth options are built, so they need the TLS settings before
	// the provider client exists.
	authOpts := []gophercloudauth.CloudOption{
		gophercloudauth.WithTLSConfig(config),
		gophercloudauth.WithAllowReauth(c.AllowReauth),
	}

	if c.TokenCache != nil && isWebSSO(cloud) {
		namespace := c.TokenCacheNamespace
		if namespace == "" {
			namespace = cloud.Name
		}

		if namespace == "" {
			namespace = defaultTokenCacheNamespace
		}

		authOpts = append(authOpts,
			gophercloudauth.WithTokenCache(c.TokenCache),
			gophercloudauth.WithTokenCacheNamespace(namespace),
		)
	}

	ao, err := cloud.ToAuthOptions(authOpts...)
	if err != nil {
		return err
	}

	client, err := openstack.NewClient(ao.GetAuthURL())
	if err != nil {
		return err
	}

	// Set UserAgent
	client.UserAgent.Prepend(terraformUserAgent(c.TerraformVersion, c.SDKVersion))

	c.EnableLogger = enableLogging(c.EnableLogger)
	var logger osClient.Logger
	if c.EnableLogger {
		logger = &osClient.DefaultLogger{}
	}

	transport := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: config}
	client.HTTPClient = http.Client{
		Transport: &osClient.RoundTripper{
			Rt:         transport,
			MaxRetries: c.MaxRetries,
			Logger:     logger,
			FormatJSON: formatJSON,
		},
	}

	if !c.DisableNoCacheHeader {
		extraHeaders := map[string][]string{
			"Cache-Control": {"no-cache"},
		}
		client.HTTPClient.Transport.(*osClient.RoundTripper).SetHeaders(extraHeaders)
	}

	if c.MaxRetries > 0 {
		client.MaxBackoffRetries = uint(c.MaxRetries)
		client.RetryBackoffFunc = osClient.RetryBackoffFunc(logger)
	}

	if !c.DelayedAuth && !c.Swauth {
		err = openstack.Authenticate(ctx, client, ao)
		if err != nil {
			return err
		}
	}

	c.AuthOpts = ao
	c.OsClient = client

	return nil
}

func (c *Config) Authenticate(ctx context.Context) error {
	if !c.DelayedAuth {
		return nil
	}

	c.Lock("auth")
	defer c.Unlock("auth")

	if c.authFailed != nil {
		return c.authFailed
	}

	if !c.authenticated {
		if err := openstack.Authenticate(ctx, c.OsClient, c.AuthOpts); err != nil {
			c.authFailed = err
			return err
		}

		// override original EndpointLocator with the one from the Config
		c.OsClient.EndpointLocator = c.EndpointLocator

		c.authenticated = true
	}

	return nil
}

func applyDefaults(eo *gophercloud.EndpointOpts, service string) {
	eo.Type = service

	for t, aliases := range gophercloud.ServiceTypeAliases {
		// we must clone the aliases slice to avoid modifying the original
		aliases := slices.Clone(aliases)

		// if the service type corresponds to the endpoint type,
		// set the aliases to the endpoint type and return
		if service == t {
			eo.Aliases = aliases
			log.Printf("[DEBUG] OpenStack Endpoint Type is: %s, aliases: %q", service, eo.Aliases)
			return
		}

		// if the service type corresponds to an alias,
		// make it the primary endpoint type and remove from aliases
		if i := slices.Index(aliases, service); i >= 0 {
			eo.Aliases = append([]string{t}, append(aliases[:i], aliases[i+1:]...)...)
			log.Printf("[DEBUG] OpenStack Endpoint Type is: %s, aliases: %q", service, eo.Aliases)
			return
		}
	}
}

// DetermineEndpoint is a helper method to determine if the user wants to
// override an endpoint returned from the catalog.
func (c *Config) DetermineEndpoint(ctx context.Context, client *gophercloud.ServiceClient, eo gophercloud.EndpointOpts, service string) (*gophercloud.ServiceClient, error) {
	// override the default gophercloud eo.Type with the desired service type
	v, ok := c.EndpointOverrides[service]
	if !ok {
		return client, nil
	}
	val, ok := v.(string)
	if !ok || val == "" || val == service {
		return client, nil
	}

	// overriden endpoint is a URL
	if u, err := url.Parse(val); err == nil && u.Scheme != "" && u.Host != "" {
		client.Endpoint = val
		client.ResourceBase = ""
		client.Type = service
		log.Printf("[DEBUG] OpenStack Endpoint for %s: %s", service, val)
		return client, nil
	}

	// overriden endpoint is a new service type
	applyDefaults(&eo, val)
	ep, err := c.OsClient.EndpointLocator(ctx, eo)
	if err != nil {
		log.Printf("[DEBUG] Cannot set a new OpenStack Endpoint %s alias: %v", val, err)
		return client, err
	}
	client.Endpoint = ep
	client.Type = val

	log.Printf("[DEBUG] OpenStack Endpoint for %s alias: %s", val, ep)
	return client, nil
}

// EndpointLocator finds a service endpoint in the catalog of the current
// token. Unlike Gophercloud's locator, it tries the service type and its
// aliases in the order of eo.Types(), so that an endpoint override that names
// an alias selects that catalog entry.
func (c *Config) EndpointLocator(_ context.Context, eo gophercloud.EndpointOpts) (string, error) {
	// aliases with the preferred order of service types
	aliases := eo.Types()
	log.Printf("[DEBUG] OpenStack Endpoint Locator aliases: %q", aliases)

	switch v := c.OsClient.GetAuthResult().(type) {
	case *gophercloudauth.AuthResult:
		return endpointURL(v.Catalog, eo, aliases)
	case gophercloudauth.AuthResult:
		return endpointURL(v.Catalog, eo, aliases)
	default:
		return "", fmt.Errorf("Unsupported authentication result type: %T", v)
	}
}

func endpointURL(catalog gophercloudauth.ServiceCatalog, opts gophercloud.EndpointOpts, aliases []string) (string, error) {
	if opts.Availability != gophercloud.AvailabilityAdmin &&
		opts.Availability != gophercloud.AvailabilityPublic &&
		opts.Availability != gophercloud.AvailabilityInternal {
		err := gophercloud.ErrInvalidInput{}
		err.Argument = "Availability"
		err.Value = opts.Availability

		return "", err
	}

	// loop over prioritized aliases and find the first matching endpoint
	for _, alias := range aliases {
		for _, entry := range catalog.Entries {
			if alias == entry.Type && (opts.Name == "" || entry.Name == opts.Name) {
				for _, endpoint := range entry.Endpoints {
					if opts.Availability != gophercloud.Availability(endpoint.Interface) {
						continue
					}

					if opts.Region != "" && endpoint.Region != opts.Region && endpoint.RegionID != opts.Region {
						continue
					}

					log.Printf("[DEBUG] OpenStack Endpoint found for %s/%s/%s: %s", entry.Type, entry.Name, opts.Region, endpoint.URL)

					return gophercloud.NormalizeURL(endpoint.URL), nil
				}
			}
		}
	}

	// Report an error if there were no matching endpoints.
	err := &gophercloud.ErrEndpointNotFound{}

	return "", err
}

// DetermineRegion is a helper method to determine the region based on
// the user's settings.
func (c *Config) DetermineRegion(region string) string {
	// If a resource-level region was not specified, and a provider-level region was set,
	// use the provider-level region.
	if region == "" && c.Region != "" {
		region = c.Region
	}

	log.Printf("[DEBUG] OpenStack Region is: %s", region)
	return region
}

// The following methods assist with the creation of individual Service Clients
// which interact with the various OpenStack services.

type commonCommonServiceClientInitFunc func(context.Context, *gophercloud.ProviderClient, gophercloud.EndpointOpts) (*gophercloud.ServiceClient, error)

func (c *Config) CommonServiceClientInit(ctx context.Context, newClient commonCommonServiceClientInitFunc, region, service string) (*gophercloud.ServiceClient, error) {
	if err := c.Authenticate(ctx); err != nil {
		return nil, err
	}

	eo := gophercloud.EndpointOpts{
		Region:       c.DetermineRegion(region),
		Availability: endpointAvailability(c.EndpointType),
	}
	applyDefaults(&eo, service)
	client, err := newClient(ctx, c.OsClient, eo)
	if err, ok := err.(*gophercloud.ErrEndpointNotFound); ok && client != nil {
		client, e := c.DetermineEndpoint(ctx, client, eo, service)
		if e != nil {
			return client, e
		}
		// if the endpoint is still not found, return the original error
		if client.ProviderClient == nil {
			return client, err
		}
	}
	if err != nil {
		return client, err
	}

	return c.DetermineEndpoint(ctx, client, eo, service)
}

func (c *Config) BlockStorageV1Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewBlockStorageV1, region, "volume")
}

func (c *Config) BlockStorageV2Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewBlockStorageV2, region, "volumev2")
}

func (c *Config) BlockStorageV3Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewBlockStorageV3, region, "volumev3")
}

func (c *Config) ComputeV2Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewComputeV2, region, "compute")
}

func (c *Config) DNSV2Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewDNSV2, region, "dns")
}

func (c *Config) IdentityV3Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewIdentityV3, region, "identity")
}

func (c *Config) ImageV2Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewImageV2, region, "image")
}

func (c *Config) MessagingV2Client(ctx context.Context, clientID string, region string) (*gophercloud.ServiceClient, error) {
	if err := c.Authenticate(ctx); err != nil {
		return nil, err
	}

	eo := gophercloud.EndpointOpts{
		Region:       c.DetermineRegion(region),
		Availability: endpointAvailability(c.EndpointType),
	}
	applyDefaults(&eo, "messaging")
	client, err := openstack.NewMessagingV2(ctx, c.OsClient, clientID, eo)
	if err, ok := err.(*gophercloud.ErrEndpointNotFound); ok && client != nil {
		client, e := c.DetermineEndpoint(ctx, client, eo, "messaging")
		if e != nil {
			return client, e
		}
		// if the endpoint is still not found, return the original error
		if client.ProviderClient == nil {
			return client, err
		}
	}
	if err != nil {
		return client, err
	}

	return c.DetermineEndpoint(ctx, client, eo, "messaging")
}

func (c *Config) NetworkingV2Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewNetworkV2, region, "network")
}

func (c *Config) ObjectStorageV1Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	if !c.Swauth {
		return c.CommonServiceClientInit(ctx, openstack.NewObjectStorageV1, region, "object-store")
	}

	// If Swift Authentication is being used, return a swauth client.
	if !c.DelayedAuth {
		return swauth.NewObjectStorageV1(ctx, c.OsClient, swauth.AuthOpts{
			User: c.Username,
			Key:  c.Password,
		})
	}

	c.Lock("SwAuth")
	defer c.Unlock("SwAuth")

	if c.swAuthFailed != nil {
		return nil, c.swAuthFailed
	}

	if c.swClient == nil {
		c.swClient, c.swAuthFailed = swauth.NewObjectStorageV1(ctx, c.OsClient, swauth.AuthOpts{
			User: c.Username,
			Key:  c.Password,
		})
		return c.swClient, c.swAuthFailed
	}

	return c.swClient, nil
}

func (c *Config) OrchestrationV1Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewOrchestrationV1, region, "orchestration")
}

func (c *Config) LoadBalancerV2Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewLoadBalancerV2, region, "load-balancer")
}

func (c *Config) DatabaseV1Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewDBV1, region, "database")
}

func (c *Config) ContainerInfraV1Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewContainerInfraV1, region, "container-infra")
}

func (c *Config) SharedfilesystemV2Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewSharedFileSystemV2, region, "sharev2")
}

func (c *Config) KeyManagerV1Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewKeyManagerV1, region, "key-manager")
}

func (c *Config) WorkflowV2Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewWorkflowV2, region, "workflowv2")
}

func (c *Config) PlacementV1Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewPlacementV1, region, "placement")
}

func (c *Config) ReservationV1Client(ctx context.Context, region string) (*gophercloud.ServiceClient, error) {
	return c.CommonServiceClientInit(ctx, openstack.NewReservationV1, region, "reservation")
}

// A wrapper to determine if logging in gophercloud should be enabled, with a fallback
// to the OS_DEBUG environment variable when no explicit configuration is passed.
func enableLogging(enable bool) bool {
	if enable {
		return true
	}

	// if OS_DEBUG is set, log the requests and responses
	if os.Getenv("OS_DEBUG") != "" {
		return true
	}

	return false
}

// endpointAvailability returns the catalog interface that an endpoint_type
// setting selects. Anything but the internal and admin interfaces is the
// public one.
func endpointAvailability(endpointType string) gophercloud.Availability {
	switch endpointType {
	case "internal", "internalURL":
		return gophercloud.AvailabilityInternal
	case "admin", "adminURL":
		return gophercloud.AvailabilityAdmin
	}

	return gophercloud.AvailabilityPublic
}
