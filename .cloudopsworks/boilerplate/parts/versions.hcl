##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#
{{- define "terragrunt_versions" }}
{{- if eq .state_type "spaces" }}
terraform_version_constraint  = ">= 1.11, <= 1.13"
{{- else }}
terraform_version_constraint  = ">= 1.11 , <= 1.13"
{{- end }}
terragrunt_version_constraint = ">= 1.2"
{{- end }}
