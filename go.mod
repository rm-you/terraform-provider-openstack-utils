module github.com/terraform-provider-openstack/utils/v2

go 1.26.11

require (
	github.com/gophercloud/gophercloud/v2 v2.16.0
	github.com/gophercloud/utils/v2 v2.0.0-20261130144151-10bef8345b5d
)

require go.yaml.in/yaml/v3 v3.0.6 // indirect

replace github.com/gophercloud/gophercloud/v2 => github.com/rm-you/gophercloud/v2 v2.0.1-0.20261218220741-df7c7cf2ac65
