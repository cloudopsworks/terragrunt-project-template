##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#
{{ template "terragrunt_vars" . }}

inputs = {
  digitalocean_region = local.region
}

# The unit declares digitalocean/digitalocean in required_providers.
# The provider reads DIGITALOCEAN_TOKEN from the environment.
generate "provider" {
  path      = "provider.g.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<EOF
{{ template "digitalocean_company_header" . -}}
provider "digitalocean" {}
EOF
}

generate "backend" {
  path      = "remote_state.g.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<EOF
{{ template "digitalocean_company_header" . -}}
{{- if eq .state_type "spaces" }}
{{ template "state_config_spaces" . }}
{{- else if eq .state_type "s3" }}
{{ template "state_config_s3" . }}
{{- else if eq .state_type "gcs" }}
{{ template "state_config_gcs" . }}
{{- else if eq .state_type "azurerm" }}
{{ template "state_config_azurerm" . }}
{{- end }}
EOF
}

{{- template "terragrunt_versions" . }}

{{- define "digitalocean_company_header" -}}
##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#
{{ end -}}
