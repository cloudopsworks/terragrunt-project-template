#!/usr/bin/env bash
##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#
set -euo pipefail

# Run real scaffold and render operations against temporary repos, never backend init,
# provider installation, or an Azure/AWS/GCP CLI. Requires the existing local tools.
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/terragrunt-scaffold.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT

fixture() {
  local name=$1 cloud=$2 backend=$3
  local mongodb=${4:-false} runner_set_enabled=${5:-false} runner_set_name=${6:-}
  local project="$tmp/$name"
  mkdir -p "$project/.cloudopsworks" "$project/deployment"
  cp -R "$root/.cloudopsworks/boilerplate" "$project/.cloudopsworks/"
  cp "$root/.cloudopsworks/.iac" "$project/.cloudopsworks/"
  git init -q "$project"
  cat >"$project/.inputs" <<INPUTS
target_cloud: $cloud
state_type: $backend
mongodb: $mongodb
openai: false
openrouter: false
hoop: false
maintainer_id: test-author
maintainer_email: author@example.invalid
zone_ownership_by: owned
zone_managed_by: owned
runner_set_enabled: $runner_set_enabled
runner_set_name: "$runner_set_name"
INPUTS
  cat >"$project/.cloudopsworks/.inputs_cicd" <<'INPUTS'
reviewers: [test-user]
required_reviewers: 1
owners: [test-org/test-team]
admin_contributors: [test-org/test-team]
triage_contributors: []
maintain_contributors: []
push_contributors: [test-org/test-team]
pull_contributors: []
INPUTS
  cat >"$project/deployment/terragrunt.hcl" <<'HCL'
include "root" {
  path = find_in_parent_folders("root.hcl")
}
HCL
}

render() {
  local project="$tmp/$1" engine block
  if ! (cd "$project" && tronador project init --no-install-tools --json) >"$project/init.json"; then
    cat "$project/init.json" >&2
    return 1
  fi
  for engine in terraform tofu; do
    (cd "$project/deployment" && terragrunt render --tf-path "$(command -v "$engine")" \
      --no-auto-init --json --log-disable) >"$project/$engine.json"
    for block in provider backend; do
      jq -er --arg block "$block" '.generate[$block].contents' "$project/$engine.json" \
        | "$engine" fmt -no-color - >"$project/$block.$engine.tf"
    done
  done
  cmp "$project/provider.terraform.tf" "$project/provider.tofu.tf"
  cmp "$project/backend.terraform.tf" "$project/backend.tofu.tf"
}

azure_inputs() {
  local project="$tmp/$1"
  cat >"$project/.inputs_mod" <<'INPUTS'
tenant_id: "00000000-0000-0000-0000-000000000001"
default_subscription_id: "00000000-0000-0000-0000-000000000002"
INPUTS
  cat >"$project/.inputs_state" <<'INPUTS'
terraform_state_tenant_id: "00000000-0000-0000-0000-000000000003"
terraform_state_subscription_id: "00000000-0000-0000-0000-000000000004"
terraform_state_storage_account: "examplestateaccount"
INPUTS
}

check_azure() {
  local name=$1 msi=$2 registration=$3 aad=$4
  local project="$tmp/$name" provider backend file
  for file in .inputs .inputs_mod .inputs_state root.hcl global-inputs.yaml state_conf.yaml \
    .cloudopsworks/cloudopsworks-ci.yaml provider.terraform.tf backend.terraform.tf; do
    diff -u <(sed -n '2,9p' "$root/AGENTS.md") <(head -n 8 "$project/$file") || return 1
  done
  provider="$project/provider.terraform.tf"
  backend="$project/backend.terraform.tf"
  grep -qF 'provider "azurerm" {' "$provider"
  grep -qF 'features {}' "$provider"
  grep -Eq 'tenant_id += "00000000-0000-0000-0000-000000000001"' "$provider"
  grep -Eq 'subscription_id += "00000000-0000-0000-0000-000000000002"' "$provider"
  grep -Eq "use_msi += $msi$" "$provider"
  grep -Eq "resource_provider_registrations += \"$registration\"" "$provider"
  grep -qF 'backend "azurerm" {' "$backend"
  grep -Eq "use_msi += $msi$" "$backend"
  grep -Eq "use_azuread_auth += $aad$" "$backend"
  grep -Eq 'tenant_id += "00000000-0000-0000-0000-000000000003"' "$backend"
  grep -Eq 'subscription_id += "00000000-0000-0000-0000-000000000004"' "$backend"
  grep -Eq 'resource_group_name += "terraform-state"' "$backend"
  grep -Eq 'storage_account_name += "examplestateaccount"' "$backend"
  grep -Eq 'container_name += "terraform-state"' "$backend"
  grep -Fq "\"$name/deployment/terraform.state\"" "$backend"
  grep -Fxq "use_msi: $msi" "$project/.inputs_mod"
  grep -Fxq "terraform_state_use_msi: $msi" "$project/.inputs_state"
}

fixture azure-sp azure azurerm
azure_inputs azure-sp
render azure-sp
check_azure azure-sp false none true
if grep -q '^mongodb_atlas:' "$tmp/azure-sp/global-inputs.yaml"; then
  echo 'The Azure scaffold must omit disabled MongoDB Atlas configuration' >&2
  exit 1
fi

fixture azure-msi azure azurerm true true azure-workload-runners
azure_inputs azure-msi
cat >>"$tmp/azure-msi/.inputs_mod" <<'INPUTS'
use_msi: true
resource_provider_registrations: core
mongodb_secret_keyvault_name: production-vault
mongodb_secret_keyvault_resourcegroup_name: production-vault-rg
mongodb_secret_name_filter: mongodb-prod-
INPUTS
printf 'terraform_state_use_msi: true\n' >>"$tmp/azure-msi/.inputs_state"
render azure-msi
check_azure azure-msi true core true
for file in .inputs .inputs_mod .inputs_state global-inputs.yaml state_conf.yaml root.hcl; do
  cp "$tmp/azure-msi/$file" "$tmp/azure-msi/$file.first"
done
grep -Fqx 'runner_set: azure-workload-runners' "$tmp/azure-msi/global-inputs.yaml"
grep -Fqx '    keyvault_name: "production-vault"' "$tmp/azure-msi/global-inputs.yaml"
grep -Fqx '    keyvault_rg_name: "production-vault-rg"' "$tmp/azure-msi/global-inputs.yaml"
grep -Fqx '    keyvault_filter: "mongodb-prod-"' "$tmp/azure-msi/global-inputs.yaml"
if grep -q 'sts_role_arn' "$tmp/azure-msi/global-inputs.yaml"; then
  echo 'The Azure MongoDB Atlas scaffold must not use the AWS STS partial' >&2
  exit 1
fi
test ! -e "$tmp/azure-msi/parts/mongodbatlas.yaml"
render azure-msi
check_azure azure-msi true core true
for file in .inputs .inputs_mod .inputs_state global-inputs.yaml state_conf.yaml root.hcl; do
  cmp "$tmp/azure-msi/$file.first" "$tmp/azure-msi/$file"
done

fixture aws-s3 aws s3
cat >"$tmp/aws-s3/.inputs_mod" <<'INPUTS'
organization_enabled: false
organization_id: "123"
org_account_id: "123456789012"
account_id: "123456789012"
default_aws_region: us-east-1
default_sts_role_arn: arn:aws:iam::123456789012:role/terraform-access-role
terraform_group_name: terraform-access
enable_assume_role_on_root: false
mongodb_secret_sts_role_arn: arn:aws:iam::123456789012:role/terraform-access-role
mongodb_secret_region: us-east-1
mongodb_secret_name: /secrets/mongodb-atlas-admin
mongodb_secret_sts_endpoint: https://sts.us-east-1.amazonaws.com
openai_secret_sts_role_arn: arn:aws:iam::123456789012:role/terraform-access-role
openai_secret_region: us-east-1
openai_secret_name: /secrets/openai-admin
openai_secret_sts_endpoint: https://sts.us-east-1.amazonaws.com
openai_secret_key: admin_api_key
openrouter_secret_sts_role_arn: arn:aws:iam::123456789012:role/terraform-access-role
openrouter_secret_region: us-east-1
openrouter_secret_name: /secrets/openrouter-admin
openrouter_secret_sts_endpoint: https://sts.us-east-1.amazonaws.com
openrouter_secret_key: api_key
INPUTS
cat >"$tmp/aws-s3/.inputs_state" <<'INPUTS'
terraform_state_bucket: example-aws-state
terraform_state_dynamodb_table: example-lock
terraform_state_kms_enabled: false
INPUTS
render aws-s3
grep -Fq 'provider "aws" {' "$tmp/aws-s3/provider.terraform.tf"
grep -Fq 'backend "s3" {' "$tmp/aws-s3/backend.terraform.tf"
grep -Fq '"aws-s3/deployment/terraform.tfstate"' "$tmp/aws-s3/backend.terraform.tf"

fixture gcp-gcs gcp gcs
cat >"$tmp/gcp-gcs/.inputs_mod" <<'INPUTS'
organization_enabled: false
organization_id: "123"
org_project_id: example-project
project_id: example-project
default_google_region: us-central1
default_impersonate_sa: terraform@example-project.iam.gserviceaccount.com
INPUTS
printf 'terraform_state_bucket: example-gcs-state\n' >"$tmp/gcp-gcs/.inputs_state"
render gcp-gcs
grep -Fq 'provider "google" {' "$tmp/gcp-gcs/provider.terraform.tf"
grep -Fq 'backend "gcs" {' "$tmp/gcp-gcs/backend.terraform.tf"
grep -Fq '"gcp-gcs/deployment/terraform.tfstate"' "$tmp/gcp-gcs/backend.terraform.tf"
if grep -q 'kms_encryption_key' "$tmp/gcp-gcs/backend.terraform.tf"; then
  echo 'A GCS backend without a configured key must omit the KMS field' >&2
  exit 1
fi

fixture gcp-gcs-kms gcp gcs
cp "$tmp/gcp-gcs/.inputs_mod" "$tmp/gcp-gcs-kms/.inputs_mod"
cat >"$tmp/gcp-gcs-kms/.inputs_state" <<'INPUTS'
terraform_state_bucket: example-gcs-state
terraform_state_encryption_key: projects/example-project/locations/global/keyRings/state/cryptoKeys/terraform
INPUTS
render gcp-gcs-kms
grep -Fq '"projects/example-project/locations/global/keyRings/state/cryptoKeys/terraform"' \
  "$tmp/gcp-gcs-kms/backend.terraform.tf"

echo 'Scaffold and render passed: Azure service principal and managed identity, AWS S3, GCP GCS (Terraform and OpenTofu).'
