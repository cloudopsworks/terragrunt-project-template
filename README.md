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
  * DigitalOcean
    * A scoped API token for the resources the project manages
    * For Spaces state, a pre-existing private, versioned bucket and a separate state access key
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
* DigitalOcean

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

### DigitalOcean with Spaces state

Run `tronador project init` in the project clone. Choose `digitalocean` for
**target cloud** and explicitly choose `spaces` for **state type**: `s3` still
means AWS S3. Enter the existing Spaces bucket name and its region, for
example `nyc3`. The workload region is a separate input. Units use the
`digitalocean/digitalocean` provider declared by their Terraform module. This scaffold does not configure
the optional MongoDB Atlas, OpenAI, OpenRouter or Hoop integrations; leave
those initializer flags off and configure any needed integrations in their own units.

| GitHub Actions secret | Purpose |
| --- | --- |
| `DIGITALOCEAN_TOKEN` | DigitalOcean provider API access. |
| `DO_STATE_ACCESS_KEY_ID` and `DO_STATE_SECRET_ACCESS_KEY` | Dedicated access to the private Spaces state bucket and its lock files. Not registry or static-content credentials. |
| `DEPLOY_GCP_CREDENTIALS` | Service-account JSON for Google Cloud projects. This is the only GCP deployment secret name read by these workflows. |

Set credentials where each job can read them: PR plans and manual plans do
not enter the protected deployment environment. Configure its reviewers for
apply/destroy separately. For local Spaces operations, export the state pair
as `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, with no AWS session token;
export `DIGITALOCEAN_TOKEN` separately. Do not put secrets in the init
answers, Terraform files or Terragrunt inputs. The generated backend uses
the [DigitalOcean regional S3 endpoint and native state locking](https://docs.digitalocean.com/products/spaces/reference/terraform-backend/).
Selecting a different backend on a project that already has state is a
separate state migration, not an initializer upgrade.

For GCS state, select `gcs` and enter the existing bucket name. Leave the
customer-managed KMS key blank to omit it, or provide the Cloud KMS key
resource name to use one.

## Terragrunt operations
### Plan output
```shell
terragrunt --non-interactive --working-dir <module-path> plan
```

### Plan apply
```shell
terragrunt --non-interactive --working-dir <module-path> apply tfplan.out
```

