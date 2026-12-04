##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#
{{- define "state_config_s3" -}}
terraform {
  backend "s3" {
    bucket         = "${local.state_conf.s3.bucket}"
    region         = "${local.state_conf.s3.region}"
%{ if try(local.state_conf.s3.kms_key_id, "") != "" ~}
    kms_key_id     = "${local.state_conf.s3.kms_key_id}"
%{ endif ~}
    dynamodb_table = "${local.state_conf.s3.dynamodb_table}"
    key            = "${local.state_prefix}/terraform.tfstate"
  }
}
{{- end -}}
{{- define "state_config_gcs" -}}
terraform {
  backend "gcs" {
    bucket             = "${local.state_conf.gcs.bucket}"
%{ if try(local.state_conf.gcs.kms_encryption_key, "") != "" ~}
    kms_encryption_key = "${local.state_conf.gcs.kms_encryption_key}"
%{ endif ~}
    prefix             = "${local.state_prefix}/terraform.tfstate"
  }
}
{{- end -}}
{{- define "state_config_spaces" -}}
terraform {
  backend "s3" {
    bucket                      = ${jsonencode(local.state_conf.spaces.bucket)}
    region                      = "us-east-1"
    key                         = "${local.state_prefix}/terraform.tfstate"
    endpoints                   = { s3 = ${jsonencode(format("https://%s.digitaloceanspaces.com", regex("^[a-z0-9-]+$", local.state_conf.spaces.region)))} }
    use_lockfile                = true
    skip_credentials_validation = true
    skip_region_validation      = true
    skip_requesting_account_id  = true
    skip_metadata_api_check     = true
    skip_s3_checksum            = true
  }
}
{{- end -}}
{{- define "state_config_azurerm" -}}
terraform {
  backend "azurerm" {
    use_msi              = ${tobool(local.state_conf.azurerm.use_msi)}
    use_azuread_auth     = ${tobool(local.state_conf.azurerm.use_azuread_auth)}
    tenant_id            = "${local.state_conf.azurerm.tenant_id}"
    subscription_id      = "${local.state_conf.azurerm.subscription_id}"
    resource_group_name  = "${local.state_conf.azurerm.resource_group_name}"
    storage_account_name = "${local.state_conf.azurerm.storage_account_name}"
    container_name       = "${local.state_conf.azurerm.container_name}"
    key                  = "${local.state_prefix}/terraform.state"
  }
}
{{- end -}}
