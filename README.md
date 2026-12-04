<!--
##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#
-->

# terragrunt-project-template
Terraform Project Build Automation Template
* Prerequisites:
  * AWS
    * Available AWS profile
    * AWS Cli
      * aws-vault binary
  * Azure
    * Available Service account with access and permissions
    * Azure Cli
  * Google Cloud
    * Available Service account with access and permissions
    * gcloud Cli
  * Terragrunt Binary
  * OpenTofu Binary
  * [Tronador CLI](https://github.com/cloudopsworks/tronador-cli)
## How to use this repository
You can use this repository as a template to create your own terraform project. <br/>
Generate your repository through the template through the github interface. <br/>
Clone the repository to your local machine. <br/>
Create a new branch to work on your project. <br/>
This project is configured to support different cloud providers, but one at a time. <br/>
* AWS
* Azure
* Google Cloud

### Initializing the project
You should initialize the project through the makefile command below. <br/>
This command will ask you a series of questions to configure the project. <br/>
*Makefile is being Deprecated*
```shell
make init/project
```
Recommended way to initialize the project is through the tronador command below. <br/>
```shell
tronador project init
```
After successful run of this command, you will have basic configuration of the project available. <br/>
Also your inputs will be saved in 2 files `.inputs` and `.inputs_mod` <br/>
`.inputs` file will have the basic inputs you provided. <br/>
`.inputs_mod` file will have the module inputs for the project you provided. <br/>

### Azure projects

Select `azure` as the target and `azurerm` for Azure Blob state. Provide the
workload tenant/subscription in `.inputs_mod` and the **state** tenant,
subscription, resource group, storage account and container in `.inputs_state`.
The two subscriptions need not be the same. The storage and container must
already exist. The default is a service principal with Microsoft Entra
authentication for Blob state; opt into managed identity separately for the
provider and backend on a runner with that identity. Required Azure resource
providers must already be registered (registration defaults to `none`).
An existing project's state key remains `<repository>/<unit>/terraform.state`;
do not rename the checkout or relocate state as part of this update.
The Azure scaffold can render MongoDB Atlas Key Vault references. The optional
OpenAI, OpenRouter and Hoop settings are not Azure-native integrations here;
leave them disabled unless your project supplies its own implementation.

## GitHub Actions: plan and approval

A pull request plans its changed Terragrunt units. Shared inputs (for example,
`root.hcl` or files under `common/`) trigger plans across the project;
`sample/` is reference material, not infrastructure. The PR comment lists
**OK** or **Failed** per unit for the proposed commit. The workflow summary adds
the failed stage or a `tf-summarize` resource-action breakdown, without state,
input/output values or instance keys. A failure does not hide later units.
An empty scope is reported as such, not as a successful infrastructure plan.
For a removed unit, the workflow checks a read-only destroy plan against the
base configuration and its original state key. Only an empty plan passes;
otherwise retire or move its state explicitly before deleting the configuration.
Forks do not receive a credentialed plan.

Configure these GitHub Environments **before enabling the workflows**. An
environment name in YAML does not install reviewers or restrict branches.

| Environment | Who or what may run | Credentials |
| --- | --- | --- |
| `iac-pr-plan` | Same-repository PRs; an independent reviewer checks the exact proposed SHA and its workflows, HCL, hooks and modules before granting access. | Plan-only identity, able to read the states/resources needed by the PR. |
| `<target>-plan` (e.g. `dev-plan`) | Manual planning on the protected default branch, without required reviewers. | Plan-only identity for that target. |
| `<target>` (e.g. `dev`) | Manual **apply** and **destroy** only. Require independent reviewers, prevent self-review, and disable protection bypass. | Deployment identity restricted to that target. |

Keep the apply/destroy identity in the protected deployment environment.
Custom manual commands use the existing repository or organization secrets
with the deployment names below, without entering that environment. Limit that
identity to the state and maintenance permissions those commands need.
A read-only plan identity also needs any backend access
required to read/lock state (for Azure, Blob data access/leases); do not let it
assume or impersonate a deployment role. Use isolated ephemeral runners without
ambient write credentials. Protect changes to the workflows, reporting scripts
and deployment configuration. Require the **Terragrunt plan result** check in
branch protection; labels and PR comments are not approval gates.

| Cloud | Plan environments | Deployment environment |
| --- | --- | --- |
| Azure (service principal) | `PLAN_AZURE_SERVICE_ID`, `PLAN_AZURE_SERVICE_SECRET`, `PLAN_AZURE_TENANT_ID`, `PLAN_AZURE_SUBSCRIPTION_ID` | `DEPLOYMENT_AZURE_SERVICE_ID`, `DEPLOYMENT_AZURE_SERVICE_SECRET`, `DEPLOYMENT_AZURE_TENANT_ID`, `DEPLOYMENT_AZURE_SUBSCRIPTION_ID` |
| AWS | `PLAN_AWS_ACCESS_KEY_ID`, `PLAN_AWS_SECRET_ACCESS_KEY`, optional `PLAN_AWS_SESSION_TOKEN` | `DEPLOYMENT_AWS_ACCESS_KEY_ID`, `DEPLOYMENT_AWS_SECRET_ACCESS_KEY`, optional `DEPLOYMENT_AWS_SESSION_TOKEN` |
| Google Cloud | `PLAN_GCP_CREDENTIALS` | `DEPLOY_GCP_CREDENTIALS` |

`BOT_TOKEN` is the only GitHub token secret to configure. PR labeling uses it
without a separate environment. PR plans never receive it: they use the built-in
read-only job token, which cannot read private modules in other repositories.
Trusted manual runs on the protected default branch can use `BOT_TOKEN` for
private GitHub module access. If Hoop is used, set `HOOP_INTEGRATION_API_URL` as a variable and
`PLAN_HOOP_API_KEY` / `HOOP_INTEGRATION_API_KEY` in the respective environments.

### Run a manual deployment

In **Terragrunt Project Deploy**, choose a target and enter a repository-relative
working directory. The default operation is **plan**, which never enters the
deployment environment. Each `.cd.deployments` entry in
`.cloudopsworks/cloudopsworks-ci.yaml` authorizes its `env` for
`environments/<env>` by default. For an existing project with a different
layout, declare its real roots explicitly, for example:

```yaml
cd:
  deployments:
    develop:
      env: dev
      scopes: [landing-zones/dev, shared/dev-network]
```

Review custom scope mappings after regenerating the project configuration.
Child directories inherit the scope. Authorize `'.'` only when that environment
really owns the whole repository. **Apply** and **destroy** each generate fresh
plans for the selected scope. Review the workflow summary before approving; the
deployment verifies the commit and every plan checksum, then applies those exact
binaries without replanning. If the default branch or state advances, generate
fresh plans. If downstream inputs depend on new upstream outputs, apply the
upstream scope first and generate new plans for its dependents. Saved binaries
can contain secrets: apply/destroy refuses to upload them from a public repo.
Use a private repo whose artifact readers are trusted to read state. Candidates are retained
for one day; no binary is published by a PR or a plan-only dispatch.
The **action** field is free text. Only `apply` and `destroy` wait for
deployment approval, including targeted forms such as `apply -target=module.api`.
Other commands run directly in the selected unit after validation. For example:

```text
import 'azurerm_resource_group.groups["shared"]' '/subscriptions/<subscription-id>/resourceGroups/shared'
state mv -dry-run terraform_data.old terraform_data.new
force-unlock -force <lock-id>
```

Enter the command, not a shell script. Quote arguments containing spaces or
resource addresses with string keys. Dispatch arguments are visible; never include secrets.

**Existing repositories:** provision environments, map existing directory
layouts and credentials, and land the `.cloudopsworks/hooks/terragrunt-*.cjs`
helpers on the base branch before switching the workflows for the first time. Tronador ships
these helpers with subsequent upgrades. The PR workflow deliberately loads them from the
trusted base, not from the proposed changes.

For local review, run `node --test tests/*.test.cjs` and `bash tests/scaffold.sh`.
Run `bash tests/upgrade.sh <previous-tag>` to verify that a standard Tronador upgrade
installs both workflows and their helpers. The fixtures use temporary repositories and local
state, not cloud credentials.

## Terragrunt operations
### Plan output
```shell
terragrunt --non-interactive --working-dir <module-path> plan
```

### Plan apply
```shell
terragrunt --non-interactive --working-dir <module-path> apply tfplan.out
```

