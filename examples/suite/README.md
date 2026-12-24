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

Fifteen Microsoft Sentinel workbooks, each a JSON file in [`workbooks`](./workbooks). Set
`workspace_id` to add them to your workspace, or leave it empty to build a new workspace and look at
them on sample data. Workbooks cost nothing to store. A new workspace bills for what it ingests.

[![Terraform Registry](https://img.shields.io/badge/registry-libre--devops-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/namespaces/libre-devops)

## Workbooks

| Workbook | Contents |
| --- | --- |
| Shift handover | Incident queue, service health and rule changes since the previous shift |
| Incident operations overview | Incident volume, response times, workload and cost, compared with the previous period |
| Incident correlation | Incidents linked by shared accounts, devices, IP addresses, files and URLs |
| Entity investigation | Activity, incidents and relationships for one account, device, IP address, file, URL or domain |
| Account compromise | Accounts with indicators of compromise, by attack stage, with remediation steps |
| Identity and sign-in analysis | Authentication methods, Conditional Access impact, legacy authentication, workload identities and risk |
| Detection coverage | Analytics rules by ATT&CK technique, content hub detections for connected data, missing data sources |
| Detection and automation activity | Analytics rule results, exclusion candidates and automation runs |
| Configuration changes | Changes to rules, automation, log sources, watchlists, the workspace and access, before and after |
| Ingestion and connector health | Data sources, connectors, ingestion delay and the rules that depend on them |
| Ingestion cost | Volume and cost per table, tables without rules, volume reduction and commitment tiers |
| Microsoft Defender for Endpoint | Devices by priority, suspicious commands, regular connections, attack surface reduction, sensor health |
| Microsoft Defender for Office 365 | Campaigns still in mailboxes, clicks, removal after delivery, allow entries, impersonation, DMARC |
| Microsoft Defender for Identity | Sensitive changes in Active Directory, paths to domain controllers, legacy protocols, reconnaissance |
| Microsoft Defender for Cloud Apps | Unusual activity, external sharing, OAuth applications, downloads, administrator activity, Copilot |

The four Defender workbooks read the Defender tables from the workspace, so the Microsoft Defender
XDR connector has to send them there. Workbooks for the Defender portal itself are in
[terraform-msgraph-xdr-workbooks](https://github.com/libre-devops/terraform-msgraph-xdr-workbooks).

## Deploy to a workspace

```shell
cp backend_override.tf.example backend_override.tf   # local state
export ARM_SUBSCRIPTION_ID="<subscription id>"
export TF_VAR_workspace_id="/subscriptions/<subscription id>/resourceGroups/<group>/providers/Microsoft.OperationalInsights/workspaces/<name>"
terraform init
terraform apply
```

Open them under **Microsoft Sentinel > Workbooks > My workbooks**. Sentinel lists only workbooks
that are saved in the resource group of its workspace, so the example puts them there.

- **Data** switches a workbook between your workspace and built-in sample data for an invented
  company.
- **Help** shows the definitions used on the page and, for each table it reads, the time of the last
  record and the connector that fills it.
- Links between workbooks find the other one by its name. Keep the names if you want the links.

## Permissions

| To | Role, on the resource group of the workspace |
| --- | --- |
| Deploy the workbooks | Workbook Contributor, or Microsoft Sentinel Contributor, which includes it |
| Open them | Microsoft Sentinel Reader |
| Add a comment from Shift handover | Microsoft Sentinel Responder |

Queries run as the person who opens the workbook. Terraform registers three resource providers,
which needs rights on the subscription. If they are registered already, set
`resource_providers_to_register = []` in `providers.tf`.

## Prices

Ingestion cost starts on the list price per GB for East US in US dollars. Set the price per GB and
the currency at the top of the page to your own.

## Third-party content

Detection coverage includes rule names and details from
[Azure/Azure-Sentinel](https://github.com/Azure/Azure-Sentinel) and names from
[MITRE ATT&CK](https://attack.mitre.org). The licences are in
[THIRD-PARTY-NOTICES.md](./THIRD-PARTY-NOTICES.md).

<!-- BEGIN_TF_DOCS -->
## Example configuration

```hcl
# The workbook suite: one JSON file per workbook in workbooks/, named as it appears in the portal.
# Set workspace_id to attach it to the Microsoft Sentinel workspace you already have. Without one,
# the example builds an empty workspace and opens the workbooks on their sample data.
locals {
  location = lookup(var.regions, var.loc, "uksouth")
  rg_name  = "rg-${var.short}-${var.loc}-${terraform.workspace}-003"
  law_name = "log-${var.short}-${var.loc}-${terraform.workspace}-003"

  build_workspace = var.workspace_id == null
  data            = coalesce(var.data, local.build_workspace ? "sample" : "live")

  # Sentinel lists only the workbooks saved in its workspace's own resource group.
  resource_group_id = local.build_workspace ? module.rg[0].ids[local.rg_name] : regex("(?i)^/subscriptions/[^/]+/resourceGroups/[^/]+", var.workspace_id)

  workbooks = {
    for f in fileset("${path.module}/workbooks", "*.json") :
    trimsuffix(f, ".json") => file("${path.module}/workbooks/${f}")
  }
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

  workspace_id     = local.build_workspace ? module.sentinel[0].onboarding_id : var.workspace_id
  baseline_enabled = false

  # The line under each workbook's title is its description. The Data switch starts on var.data.
  workbooks = {
    for name, json in local.workbooks : name => {
      description = split("\n", jsondecode(json).items[0].content.json)[1]
      data_json   = replace(json, "\"value\": \"live\"", "\"value\": \"${local.data}\"")
    }
  }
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
| <a name="input_data"></a> [data](#input\_data) | What the workbooks open on: "live" or "sample". Defaults to live for an existing workspace and sample for the one the example builds. Anyone can switch it on the page. | `string` | `null` | no |
| <a name="input_deployed_branch"></a> [deployed\_branch](#input\_deployed\_branch) | Git branch the deployment came from. Auto-filled in CI from TF\_VAR\_deployed\_branch. | `string` | `""` | no |
| <a name="input_deployed_repo"></a> [deployed\_repo](#input\_deployed\_repo) | Repository URL the deployment came from. Auto-filled in CI from TF\_VAR\_deployed\_repo. | `string` | `""` | no |
| <a name="input_loc"></a> [loc](#input\_loc) | Outfix: short Azure region code used in resource names (for example uks). | `string` | `"uks"` | no |
| <a name="input_regions"></a> [regions](#input\_regions) | Map of short region codes to Azure region slugs. | `map(string)` | <pre>{<br/>  "eus": "eastus",<br/>  "euw": "westeurope",<br/>  "uks": "uksouth",<br/>  "ukw": "ukwest"<br/>}</pre> | no |
| <a name="input_short"></a> [short](#input\_short) | Infix: short product code used in resource names. | `string` | `"ldo"` | no |
| <a name="input_workspace_id"></a> [workspace\_id](#input\_workspace\_id) | Resource id of the Microsoft Sentinel workspace to attach the workbooks to. Leave empty to build a new, empty one. | `string` | `null` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_workbook_ids_zipmap"></a> [workbook\_ids\_zipmap](#output\_workbook\_ids\_zipmap) | Map of workbook name to { name, id }. |
<!-- END_TF_DOCS -->
