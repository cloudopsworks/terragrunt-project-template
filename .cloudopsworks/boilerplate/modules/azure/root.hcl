##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#
{{ template "terragrunt_vars" . }}

# Generate global provider block
generate "provider" {
  path      = "provider.g.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<EOF
##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#
  provider "azurerm" {
    features {}
    tenant_id                       = "${local.global_vars.account.tenant_id}"
    subscription_id                 = "${local.global_vars.default.subscription_id}"
    use_msi                         = ${tobool(try(local.global_vars.default.use_msi, false))}
    resource_provider_registrations = "${try(local.global_vars.default.resource_provider_registrations, "none")}"
  }
EOF
}

# Generate remote state block
generate "backend" {
  path      = "remote_state.g.tf"
  if_exists = "overwrite_terragrunt"
  contents = <<EOF
##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#
{{ if eq .state_type "s3" }}
{{ template "state_config_s3" . }}
{{- end }}
{{- if eq .state_type "gcs" }}
{{ template "state_config_gcs" . }}
{{- end }}
{{- if eq .state_type "azurerm" }}
{{ template "state_config_azurerm" . }}
{{- end }}
EOF
}

{{- template "terragrunt_versions" . }}
