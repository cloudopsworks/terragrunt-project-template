#!/usr/bin/env bash
##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#

# Requires Tronador with Boilerplate on PATH or in its tool cache, Terragrunt,
# jq, Terraform, and OpenTofu. Renders only; no cloud credentials or APIs.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

matches() {
  local pattern=$1 file=$2
  if ! grep -Eq "$pattern" "$file"; then
    printf 'FAIL: %s did not match %s\n' "$file" "$pattern" >&2
    cat "$file" >&2
    exit 1
  fi
}

absent() {
  local pattern=$1 file=$2
  if grep -Eq "$pattern" "$file"; then
    printf 'FAIL: %s unexpectedly matched %s\n' "$file" "$pattern" >&2
    exit 1
  fi
}

project() {
  local name=$1 cloud=$2 state=$3
  cd "$scratch"
  mkdir -p "$name/.cloudopsworks"
  cd "$name"
  cp -R "$repo/.cloudopsworks/boilerplate" "$repo/.cloudopsworks/.iac" .cloudopsworks/
  git init -q
  cat >.inputs <<EOF
target_cloud: $cloud
state_type: $state
mongodb: false
openai: false
openrouter: false
hoop: false
maintainer_id: fixture
maintainer_email: fixture@example.invalid
zone_ownership_by: owned
zone_managed_by: owned
runner_set_enabled: false
runner_set_name: ""
EOF
  cat >.cloudopsworks/.inputs_cicd <<'EOF'
reviewers: [fixture]
required_reviewers: 1
owners: [fixture]
admin_contributors: []
triage_contributors: []
maintain_contributors: []
push_contributors: []
pull_contributors: []
EOF
  mkdir -p zone/unit
  cat >zone/unit/terragrunt.hcl <<'EOF'
include "root" {
  path = find_in_parent_folders("root.hcl")
}
EOF
}

render() {
  if ! tronador project init --no-install-tools </dev/null >init.log 2>&1; then
    cat init.log >&2
    exit 1
  fi
  (
    cd zone/unit
    terragrunt render --json --non-interactive --log-level error >../../render.json
  )
  jq -er '.generate.backend.contents' render.json >backend.tf
  jq -er '.generate.provider.contents' render.json >provider.tf
  for engine in terraform tofu; do
    "$engine" fmt - <backend.tf >/dev/null
    "$engine" fmt - <provider.tf >/dev/null
  done
  printf 'OK: %s\n' "${PWD##*/}"
}

project aws-s3 aws s3
cat >.inputs_mod <<'EOF'
organization_enabled: false
organization_id: ""
org_account_id: "123456789012"
account_id: "123456789012"
default_aws_region: us-west-2
default_sts_role_arn: arn:aws:iam::123456789012:role/terraform-access-role
terraform_group_name: terraform-access
enable_assume_role_on_root: false
mongodb_secret_sts_role_arn: arn:aws:iam::123456789012:role/terraform-access-role
mongodb_secret_region: us-east-1
mongodb_secret_name: /secrets/fixture
mongodb_secret_sts_endpoint: https://sts.us-east-1.amazonaws.com
openai_secret_sts_role_arn: arn:aws:iam::123456789012:role/terraform-access-role
openai_secret_region: us-east-1
openai_secret_name: /secrets/fixture
openai_secret_sts_endpoint: https://sts.us-east-1.amazonaws.com
openai_secret_key: api-key
openai_organization_id: ""
openrouter_secret_sts_role_arn: arn:aws:iam::123456789012:role/terraform-access-role
openrouter_secret_region: us-east-1
openrouter_secret_name: /secrets/fixture
openrouter_secret_sts_endpoint: https://sts.us-east-1.amazonaws.com
openrouter_secret_key: api-key
EOF
cat >.inputs_state <<'EOF'
terraform_state_bucket: fixture-states
terraform_state_region: us-east-1
terraform_state_kms_enabled: false
terraform_state_kms_key_id: ""
terraform_state_dynamodb_table: fixture-locks
EOF
cp .inputs main-fixture.yaml
cp .inputs_mod module-fixture.yaml
render
matches 'provider "aws"' provider.tf
matches 'region *= "us-west-2"' provider.tf
matches 'backend "s3"' backend.tf
matches 'key *= "aws-s3/zone/unit/terraform\.tfstate"' backend.tf
matches 'dynamodb_table *= "fixture-locks"' backend.tf

# An unsupported cloud/backend combination must not overwrite existing state
# configuration before the initializer rejects it.
cp state_conf.yaml previous-state-conf.yaml
sed 's/^state_type: s3$/state_type: spaces/' main-fixture.yaml >.inputs
cp module-fixture.yaml .inputs_mod
cat >.inputs_state <<'EOF'
terraform_state_bucket: incompatible-backend
terraform_state_region: nyc3
EOF
if tronador project init --no-install-tools </dev/null >init-invalid.log 2>&1; then
  printf 'FAIL: Spaces was accepted on a non-DigitalOcean project\n' >&2
  exit 1
fi
matches 'Spaces state is supported by the DigitalOcean project scaffold only' init-invalid.log
cmp state_conf.yaml previous-state-conf.yaml

project azure-azurerm azure azurerm
cat >.inputs_mod <<'EOF'
tenant_id: "11111111-1111-1111-1111-111111111111"
default_subscription_id: "22222222-2222-2222-2222-222222222222"
use_msi: false
resource_provider_registrations: none
EOF
cat >.inputs_state <<'EOF'
terraform_state_tenant_id: "33333333-3333-3333-3333-333333333333"
terraform_state_subscription_id: "44444444-4444-4444-4444-444444444444"
terraform_state_rg: terraform-state
terraform_state_storage_account: fixturestates
terraform_state_container_name: terraform-state
terraform_state_use_msi: false
terraform_state_use_azuread: true
EOF
render
matches 'provider "azurerm"' provider.tf
matches 'subscription_id *= "22222222-2222-2222-2222-222222222222"' provider.tf
matches 'backend "azurerm"' backend.tf
matches 'key *= "azure-azurerm/zone/unit/terraform\.state"' backend.tf
matches 'subscription_id *= "44444444-4444-4444-4444-444444444444"' backend.tf

kms_key=projects/fixture-project/locations/us/keyRings/state/cryptoKeys/terraform
for variant in without-kms with-kms; do
  project "gcp-${variant}" gcp gcs
  cat >.inputs_mod <<'EOF'
organization_enabled: false
organization_id: ""
org_project_id: ""
project_id: fixture-project
default_google_region: us-central1
default_impersonate_sa: terraform@fixture-project.iam.gserviceaccount.com
EOF
  printf 'terraform_state_bucket: fixture-states\n' >.inputs_state
  if [[ "$variant" == with-kms ]]; then
    printf 'terraform_state_encryption_key: %s\n' "$kms_key" >>.inputs_state
  fi
  render
  matches 'provider "google"' provider.tf
  matches 'project *= "fixture-project"' provider.tf
  matches 'backend "gcs"' backend.tf
  matches "prefix *= \"gcp-${variant}/zone/unit/terraform\.tfstate\"" backend.tf
  if [[ "$variant" == with-kms ]]; then
    matches "kms_encryption_key *= \"$kms_key\"" backend.tf
  else
    absent 'kms_encryption_key' backend.tf
  fi
done

project digitalocean-spaces digitalocean spaces
cat >.inputs_mod <<'EOF'
default_digitalocean_region: ams3
EOF
cat >.inputs_state <<'EOF'
terraform_state_bucket: fixture-states
terraform_state_region: nyc3
EOF
render
matches 'provider "digitalocean"' provider.tf
matches '^ *region: "?ams3"?$' global-inputs.yaml
jq -e '.inputs.digitalocean_region == "ams3"' render.json >/dev/null
matches 'backend "s3"' backend.tf
matches 'bucket *= "fixture-states"' backend.tf
matches 's3 *= "https://nyc3\.digitaloceanspaces\.com"' backend.tf
matches 'key *= "digitalocean-spaces/zone/unit/terraform\.tfstate"' backend.tf
matches 'use_lockfile *= true' backend.tf
absent 'access_key|secret_key' backend.tf

printf 'region: fra1\n' >zone/region-inputs.yaml
(
  cd zone/unit
  terragrunt render --json --non-interactive --log-level error |
    jq -e '.inputs.digitalocean_region == "fra1"' >/dev/null
)
