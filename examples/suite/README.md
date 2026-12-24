<!--
  Header for the suite example README. Edit this file, then run `just docs`
  (or ./Sort-LdoTerraform.ps1 -IncludeExamples) to regenerate the section between the markers.
  The example's main.tf is embedded into the README automatically (see .terraform-docs.yml).
-->
<div align="center">
  <a href="https://libredevops.org">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
      <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="200">
    </picture>
  </a>
</div>

# Suite example

All fifteen shipped workbooks. Set `workspace_id` to add them to your Microsoft Sentinel workspace, or
leave it empty to build a new workspace and look at them on sample data. Workbooks cost nothing to
store. A new workspace bills for what it ingests.

[![Terraform Registry](https://img.shields.io/badge/registry-libre--devops-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/namespaces/libre-devops)

What each one shows, and the roles needed to deploy and open them, is in the
[module's README](https://github.com/libre-devops/terraform-azurerm-sentinel-workbook#workbooks).

## Deploy to a workspace

```shell
cp backend_override.tf.example backend_override.tf   # local state
export ARM_SUBSCRIPTION_ID="<subscription id>"
export TF_VAR_workspace_id="/subscriptions/<subscription id>/resourceGroups/<group>/providers/Microsoft.OperationalInsights/workspaces/<name>"
terraform init
terraform apply
```

Open them under **Microsoft Sentinel > Workbooks > My workbooks**. The **Data** setting on each page
switches between your workspace and the sample data. To open them on the sample data in your own
workspace too, set `TF_VAR_sample_data=true`.

Terraform registers three resource providers, which needs rights on the subscription. If they are
registered already, set `resource_providers_to_register = []` in `providers.tf`.

<!-- BEGIN_TF_DOCS -->
## Example configuration

```hcl
# All fifteen shipped workbooks. Set workspace_id to add them to the Microsoft Sentinel workspace
# you already have. Without one, the example builds an empty workspace and opens the workbooks on
# their sample data.
locals {
  location = lookup(var.regions, var.loc, "uksouth")
  rg_name  = "rg-${var.short}-${var.loc}-${terraform.workspace}-003"
  law_name = "log-${var.short}-${var.loc}-${terraform.workspace}-003"

  build_workspace = var.workspace_id == null

  # Sentinel lists only the workbooks saved in its workspace's own resource group.
  resource_group_id = local.build_workspace ? module.rg[0].ids[local.rg_name] : regex("(?i)^/subscriptions/[^/]+/resourceGroups/[^/]+", var.workspace_id)
}

module "tags" {
  source  = "libre-devops/tags/azurerm"
  version = "~> 4.0"

  cost_centre     = "1888/67"
  owner           = "platform@example.com"
  deployed_branch = var.deployed_branch
  deployed_repo   = var.deployed_repo
  additional_tags = { Application = "terraform-azurerm-sentinel-workbook" }
}

module "rg" {
  source  = "libre-devops/rg/azurerm"
  version = "~> 5.0"
  count   = local.build_workspace ? 1 : 0

  resource_groups = [{ name = local.rg_name, location = local.location, tags = module.tags.tags }]
}

module "log_analytics" {
  source  = "libre-devops/log-analytics-workspace/azurerm"
  version = "~> 5.0"
  count   = local.build_workspace ? 1 : 0

  resource_group_id = local.resource_group_id
  location          = local.location
  tags              = module.tags.tags

  log_analytics_workspaces = { (local.law_name) = {} }
}

module "sentinel" {
  source  = "libre-devops/sentinel/azurerm"
  version = "~> 5.0"
  count   = local.build_workspace ? 1 : 0

  workspace_id = module.log_analytics[0].workspace_ids[local.law_name]
}

module "suite" {
  source = "../../"

  resource_group_id = local.resource_group_id
  location          = local.location
  tags              = module.tags.tags

  workspace_id        = local.build_workspace ? module.sentinel[0].onboarding_id : var.workspace_id
  suite_enabled       = true
  sample_data_enabled = coalesce(var.sample_data, local.build_workspace)
}
```

## Requirements

| Name | Version |
| ---- | ------- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.17.0, < 2.0.0 |
| <a name="requirement_azapi"></a> [azapi](#requirement\_azapi) | >= 2.0.0, < 3.0.0 |
| <a name="requirement_azurerm"></a> [azurerm](#requirement\_azurerm) | >= 5.0.0, < 6.0.0 |
| <a name="requirement_random"></a> [random](#requirement\_random) | >= 3.0.0, < 4.0.0 |

## Providers

No providers.

## Modules

| Name | Source | Version |
| ---- | ------ | ------- |
| <a name="module_log_analytics"></a> [log\_analytics](#module\_log\_analytics) | libre-devops/log-analytics-workspace/azurerm | ~> 5.0 |
| <a name="module_rg"></a> [rg](#module\_rg) | libre-devops/rg/azurerm | ~> 5.0 |
| <a name="module_sentinel"></a> [sentinel](#module\_sentinel) | libre-devops/sentinel/azurerm | ~> 5.0 |
| <a name="module_suite"></a> [suite](#module\_suite) | ../../ | n/a |
| <a name="module_tags"></a> [tags](#module\_tags) | libre-devops/tags/azurerm | ~> 4.0 |

## Resources

No resources.

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_deployed_branch"></a> [deployed\_branch](#input\_deployed\_branch) | Git branch the deployment came from. Auto-filled in CI from TF\_VAR\_deployed\_branch. | `string` | `""` | no |
| <a name="input_deployed_repo"></a> [deployed\_repo](#input\_deployed\_repo) | Repository URL the deployment came from. Auto-filled in CI from TF\_VAR\_deployed\_repo. | `string` | `""` | no |
| <a name="input_loc"></a> [loc](#input\_loc) | Outfix: short Azure region code used in resource names (for example uks). | `string` | `"uks"` | no |
| <a name="input_regions"></a> [regions](#input\_regions) | Map of short region codes to Azure region slugs. | `map(string)` | <pre>{<br/>  "eus": "eastus",<br/>  "euw": "westeurope",<br/>  "uks": "uksouth",<br/>  "ukw": "ukwest"<br/>}</pre> | no |
| <a name="input_sample_data"></a> [sample\_data](#input\_sample\_data) | Whether the workbooks open on their sample data. Defaults to true for the empty workspace the example builds and false for an existing one. | `bool` | `null` | no |
| <a name="input_short"></a> [short](#input\_short) | Infix: short product code used in resource names. | `string` | `"ldo"` | no |
| <a name="input_workspace_id"></a> [workspace\_id](#input\_workspace\_id) | Resource id of the Microsoft Sentinel workspace to attach the workbooks to. Leave empty to build a new, empty one. | `string` | `null` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_workbook_ids_zipmap"></a> [workbook\_ids\_zipmap](#output\_workbook\_ids\_zipmap) | Map of workbook name to { name, id }. |
<!-- END_TF_DOCS -->
