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
terraform_version_constraint  = ">= 1.10, <1.12"
{{- else }}
terraform_version_constraint  = ">= 1.9 , <1.12"
{{- end }}
terragrunt_version_constraint = ">= 0.93"
{{- end }}
