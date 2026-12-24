<!--
  Keep the title and badges OUTSIDE the centered <div>: the Terraform Registry's markdown renderer
  does not parse markdown inside an HTML block, so a # heading or [![badge]] in the div renders as
  literal text on the registry. Only the logo (HTML) goes in the div.
-->
<div align="center">
  <a href="https://libredevops.org">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
      <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="300">
    </picture>
  </a>
</div>

# Terraform Azure Sentinel Workbook

Microsoft Sentinel workbooks: fifteen ready-made ones with sample data built in, your own, and gallery templates.

[![CI](https://github.com/libre-devops/terraform-azurerm-sentinel-workbook/actions/workflows/ci.yml/badge.svg)](https://github.com/libre-devops/terraform-azurerm-sentinel-workbook/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/libre-devops/terraform-azurerm-sentinel-workbook?sort=semver&label=release)](https://github.com/libre-devops/terraform-azurerm-sentinel-workbook/releases/latest)
[![Terraform Registry](https://img.shields.io/badge/registry-libre--devops-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/namespaces/libre-devops)
[![License](https://img.shields.io/github/license/libre-devops/terraform-azurerm-sentinel-workbook)](./LICENSE)

---

## Overview

Microsoft Sentinel workbooks are Azure Monitor workbooks (`Microsoft.Insights/workbooks`, deployed
with the `azurerm_application_insights_workbook` resource) that have the `sentinel` category and the
workspace as their source.

- **Shipped workbooks.** The module comes with [fifteen](#workbooks). Four are deployed by default,
  `suite_enabled = true` adds the other eleven, and `baseline_overrides` renames, retags, adds or
  drops single ones.
- **Sample data.** Each shipped workbook holds data for an invented company. The **Data** setting on
  the page switches to it, and `sample_data_enabled = true` opens the workbooks on it, so you can look
  at all of them in an empty workspace.
- **Your own workbooks.** Paste the JSON from the portal's Advanced Editor ("Gallery Template") into
  `data_json`. The module derives the lowercase GUID that Azure requires as a name from your label
  (set `name` to adopt an existing workbook), lowercases the source id and sets the category. A check
  warns about a body that was exported from another workspace, because it would query that one.
- **Gallery templates.** `workbook_templates` appear on the gallery's Templates tab, by default in the
  Sentinel gallery (`microsoft.securityinsightsarg/sentinel`).
- **Bring-your-own storage.** `storage_container_id` and an identity go together, and the module
  refuses one without the other. Azure takes only a user-assigned identity on a workbook, so set
  `identity = { type = "UserAssigned", identity_ids = [...] }`. There is no default identity.
- **Example incidents.** `create_example_incidents = true` creates six incidents titled `[Example]`
  through the Sentinel API. Off by default; destroy removes them.
- **Onboarding.** `workspace_id` takes a workspace id or the sentinel module's `onboarding_id`, which
  makes the workbooks wait until the workspace is onboarded.

Requires Terraform >= 1.17, azurerm >= 5.0 and azapi >= 2.0 (for the example incidents). Pairs with
[`libre-devops/sentinel/azurerm`](https://registry.terraform.io/modules/libre-devops/sentinel/azurerm/latest),
which onboards the workspace.

## Workbooks

| Key | Workbook | Contents |
| --- | --- | --- |
| **Deployed by default** | | |
| `incident-overview` | Incident operations overview | Incident volume, response times, workload and cost, compared with the previous period |
| `detection-activity` | Detection and automation activity | Analytics rule results, exclusion candidates, overlapping rules and automation runs |
| `ingestion-health` | Ingestion and connector health | Data sources, connectors, ingestion delay and the rules that depend on them |
| `identity-signin-analysis` | Identity and sign-in analysis | Authentication methods, Conditional Access impact, legacy authentication, workload identities and risk |
| **With `suite_enabled`** | | |
| `shift-handover` | Shift handover | Incident queue, service health and rule changes since the previous shift |
| `incident-correlation` | Incident correlation | Incidents linked by shared accounts, devices, IP addresses, files and URLs |
| `entity-investigation` | Entity investigation | Activity, incidents and relationships for one account, device, IP address, file, URL or domain |
| `account-compromise` | Account compromise | Accounts with indicators of compromise, by attack stage, with remediation steps |
| `detection-coverage` | Detection coverage | Analytics rules by ATT&CK technique, content hub detections for connected data, missing data sources |
| `configuration-changes` | Configuration changes | Changes to rules, automation, log sources, watchlists, the workspace and access, before and after |
| `ingestion-cost` | Ingestion cost | Volume and cost per table, tables without rules, volume reduction and commitment tiers |
| `defender-endpoint` | Microsoft Defender for Endpoint | Devices by priority, suspicious commands, regular connections, attack surface reduction, sensor health |
| `defender-office-365` | Microsoft Defender for Office 365 | Campaigns still in mailboxes, clicks, removal after delivery, allow entries, impersonation, DMARC |
| `defender-identity` | Microsoft Defender for Identity | Sensitive changes in Active Directory, paths to domain controllers, legacy protocols, reconnaissance |
| `defender-cloud-apps` | Microsoft Defender for Cloud Apps | Unusual activity, external sharing, OAuth applications, downloads, administrator activity, Copilot |

- Sentinel lists only the workbooks saved in the resource group of its workspace, so pass that group
  as `resource_group_id`.
- **Help** on each page shows the definitions and, for each table it reads, the last record and the
  connector that fills it. A table that is missing counts as empty.
- The four Defender workbooks need the Microsoft Defender XDR connector to send the Defender tables to
  the workspace. Defender Vulnerability Management tables stay in the Defender portal. Workbooks for
  that portal are in
  [terraform-msgraph-xdr-workbooks](https://github.com/libre-devops/terraform-msgraph-xdr-workbooks).
- Buttons that open another workbook find it by its display name and are hidden when it is not there.
- Ingestion cost starts on the list price per GB for East US in US dollars. Set your own price and
  currency at the top of the page.

### Permissions

| To | Role, on the resource group of the workspace |
| --- | --- |
| Deploy the workbooks | Workbook Contributor, or Microsoft Sentinel Contributor, which includes it |
| Open them | Microsoft Sentinel Reader |
| Add a comment from Shift handover | Microsoft Sentinel Responder |

Queries run as the person who opens the workbook.

## Usage

```hcl
module "sentinel" {
  source  = "libre-devops/sentinel/azurerm"
  version = "~> 5.0"

  workspace_id = module.log_analytics.workspace_ids["log-ldo-uks-prd-001"]
}

module "sentinel_workbook" {
  source  = "libre-devops/sentinel-workbook/azurerm"
  version = "~> 5.0"

  resource_group_id = module.rg.ids["rg-ldo-uks-prd-001"]
  location          = "uksouth"
  tags              = module.tags.tags

  workspace_id = module.sentinel.onboarding_id

  # All fifteen shipped workbooks, except one.
  suite_enabled      = true
  baseline_overrides = { "defender-identity" = { enabled = false } }

  workbooks = {
    "our-soc-dashboard" = {
      data_json = file("${path.module}/workbooks/soc-dashboard.json")
    }
  }
}
```

## Upgrading from 5.1.x to 5.2.0

The four default workbooks have new content. Their keys, display names and resource names stay the
same, so the plan updates them in place and links to them keep working.

- To keep an old one, copy its file from
  [`files/catalog` in 5.1.0](https://github.com/libre-devops/terraform-azurerm-sentinel-workbook/tree/5.1.0/files/catalog),
  pass it in `workbooks` under a label of your own, and set `enabled = false` for its key in
  `baseline_overrides`.
- The other eleven are off until you set `suite_enabled = true` or name them in `baseline_overrides`.

## Upgrading from 5.0.x to 5.1.0

The workbook identity takes the same input shape as every other libre-devops module. Nothing
changes for a workbook that leaves `identity` unset: it still has no identity, and the plan shows
no change to it.

- `identity = { type = "SystemAssigned" }` is now refused at plan. Azure takes only a user-assigned
  identity on `Microsoft.Insights/workbooks`, so it refused that type at apply before.
- `identity = { type = "None" }` is accepted and means no identity, the same as leaving it unset.
- 5.1.0 checks at plan time that `identity_ids` is set for `UserAssigned` and only then.

## Examples

- [`examples/minimal`](./examples/minimal) - only placement: the four default workbooks on a newly
  onboarded workspace.
- [`examples/complete`](./examples/complete) - default workbooks changed through overrides, one suite
  workbook added by name, a workbook of your own, a gallery template and the example incidents.
- [`examples/suite`](./examples/suite) - all fifteen, in your workspace or in a new one on sample data.

## Developing

Local work needs **PowerShell 7+** and **[`just`](https://github.com/casey/just)**, because the recipes
wrap the [LibreDevOpsHelpers](https://www.powershellgallery.com/packages/LibreDevOpsHelpers)
PowerShell module (the same engine the `libre-devops/terraform-azure` action runs in CI). Install
just with `brew install just`, or `uv tool add rust-just` then `uv run just <recipe>`.

Run `just` to list recipes: `just update-ldo-pwsh` (install or force-update LibreDevOpsHelpers from
PSGallery), `just validate`, `just scan` (Trivy only), `just pwsh-analyze` (PSScriptAnalyzer only),
`just plan`, `just apply`, `just destroy`, `just e2e`, `just test`, and `just docs` (the
plan/apply/destroy recipes mirror the action, including the storage firewall dance; `just e2e`
applies an example then always destroys it, defaulting to `minimal`, so nothing is left running).
Releasing is also `just`:
`just increment-release [patch|minor|major]` bumps, tags, and publishes a GitHub release, and the
Terraform Registry picks up the tag.

The shipped workbooks are written in Python in [`tools/workbooks`](./tools/workbooks), which needs
[uv](https://docs.astral.sh/uv/). Change them there, not in `files/catalog`: `just workbooks` writes
the files, `just workbooks-check` validates them (CI does too), and `just workbooks-run` runs every
query on Microsoft's public demo workspace.

## Third-party content

Detection coverage lists analytics rules from
[Azure/Azure-Sentinel](https://github.com/Azure/Azure-Sentinel), and several workbooks use names from
[MITRE ATT&CK](https://attack.mitre.org). The licences are in
[THIRD-PARTY-NOTICES.md](./THIRD-PARTY-NOTICES.md).

## Security scan exceptions

This module is scanned with [Trivy](https://github.com/aquasecurity/trivy); HIGH and CRITICAL
findings fail the build. Any waiver is a deliberate, reviewed decision, never a way to quiet a
finding that should be fixed. Waivers live in a `.trivyignore.yaml` (the machine-applied source of
truth, passed to Trivy with `--ignorefile`) and are mirrored in a table here so the reason is
auditable.

There are currently **no exceptions**: the module and its examples scan clean.

## Reference

The Requirements, Providers, Inputs, Outputs, and Resources below are generated by `terraform-docs`.

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
| ---- | ------- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.17.0, < 2.0.0 |
| <a name="requirement_azapi"></a> [azapi](#requirement\_azapi) | >= 2.0.0, < 3.0.0 |
| <a name="requirement_azurerm"></a> [azurerm](#requirement\_azurerm) | >= 5.0.0, < 6.0.0 |

## Providers

| Name | Version |
| ---- | ------- |
| <a name="provider_azapi"></a> [azapi](#provider\_azapi) | >= 2.0.0, < 3.0.0 |
| <a name="provider_azurerm"></a> [azurerm](#provider\_azurerm) | >= 5.0.0, < 6.0.0 |

## Modules

No modules.

## Resources

| Name | Type |
| ---- | ---- |
| [azapi_resource.example_incident](https://registry.terraform.io/providers/Azure/azapi/latest/docs/resources/resource) | resource |
| [azurerm_application_insights_workbook.this](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/application_insights_workbook) | resource |
| [azurerm_application_insights_workbook_template.this](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/application_insights_workbook_template) | resource |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_baseline_enabled"></a> [baseline\_enabled](#input\_baseline\_enabled) | Deploy the four baseline workbooks: incident-overview, identity-signin-analysis, ingestion-health and detection-activity. On by default. Drop or change single ones with baseline\_overrides. | `bool` | `true` | no |
| <a name="input_baseline_overrides"></a> [baseline\_overrides](#input\_baseline\_overrides) | Settings for single shipped workbooks, by key (the README lists the keys). Set enabled = false to<br/>leave one out, or change its display\_name, category or tags. A suite workbook named here is deployed<br/>even when suite\_enabled is false, so { "shift-handover" = {} } adds just that one. Links between the<br/>workbooks find the other one by its display name. | <pre>map(object({<br/>    enabled      = optional(bool, true)<br/>    display_name = optional(string)<br/>    category     = optional(string)<br/>    tags         = optional(map(string))<br/>  }))</pre> | `{}` | no |
| <a name="input_create_example_incidents"></a> [create\_example\_incidents](#input\_create\_example\_incidents) | Seed a small set of clearly labelled example incidents (via the Sentinel incidents API, the same<br/>surface as the portal's manual incident creation), so the workspace has incidents to look at. Every<br/>title is prefixed "[Example]", the mix covers severities, statuses and closures, and destroying the<br/>module removes them. Requires the workspace to be onboarded to Sentinel. For demo and development<br/>workspaces; leave off in production. To see the shipped workbooks with data without adding anything<br/>to the workspace, use sample\_data\_enabled. | `bool` | `false` | no |
| <a name="input_location"></a> [location](#input\_location) | The Azure region the workbooks live in. | `string` | n/a | yes |
| <a name="input_resource_group_id"></a> [resource\_group\_id](#input\_resource\_group\_id) | The id of the resource group the workbooks land in (workbooks are Microsoft.Insights resources, resource group scoped). Parsed for the resource group name. | `string` | n/a | yes |
| <a name="input_sample_data_enabled"></a> [sample\_data\_enabled](#input\_sample\_data\_enabled) | Open the shipped workbooks on their built-in sample data instead of the workspace's own. Anyone can switch between the two on the page, with the Data setting. | `bool` | `false` | no |
| <a name="input_suite_enabled"></a> [suite\_enabled](#input\_suite\_enabled) | Deploy the other eleven shipped workbooks as well: shift handover, incident correlation, entity investigation, account compromise, detection coverage, ingestion cost, configuration changes, and one each for Defender for Endpoint, Office 365, Identity and Cloud Apps. Off by default. Add single ones with baseline\_overrides. | `bool` | `false` | no |
| <a name="input_tags"></a> [tags](#input\_tags) | Tags applied to every workbook and template (merged with any per-item tags). | `map(string)` | `{}` | no |
| <a name="input_workbook_templates"></a> [workbook\_templates](#input\_workbook\_templates) | Workbook gallery templates keyed by a label. Templates appear in the workbook gallery's Templates<br/>tab for self-serve instantiation instead of cluttering saved workbooks. template\_data is the<br/>template JSON; galleries defaults to the Sentinel workbook gallery<br/>(microsoft.securityinsightsarg/sentinel) under the given category. | <pre>map(object({<br/>    template_data = string<br/><br/>    author    = optional(string)<br/>    priority  = optional(number)<br/>    localized = optional(string)<br/>    tags      = optional(map(string))<br/><br/>    galleries = optional(list(object({<br/>      category      = string<br/>      name          = optional(string)<br/>      order         = optional(number)<br/>      resource_type = optional(string, "microsoft.securityinsightsarg/sentinel")<br/>      type          = optional(string, "workbook")<br/>    })))<br/>  }))</pre> | `{}` | no |
| <a name="input_workbooks"></a> [workbooks](#input\_workbooks) | Custom workbooks keyed by a label that doubles as the display name unless display\_name is set.<br/>data\_json is the workbook body (the JSON from the portal's Advanced Editor, "Gallery Template"<br/>format); the module injects the workspace as the fallback resource id unless the body already<br/>carries one. Azure requires the resource name to be a lowercase UUID: the module derives a<br/>deterministic one from the label (uuidv5); set name to adopt an existing workbook. category<br/>defaults to sentinel so the workbook lands in the Sentinel gallery.<br/><br/>storage\_container\_id (bring-your-own storage for the workbook content) requires an identity with<br/>data-plane rights on the container, and the two must travel together. Azure takes only a<br/>user-assigned identity on a workbook, so there is no default identity: unset (or<br/>{ type = "None" }) means none, { type = "UserAssigned", identity\_ids = [...] } sets one, and<br/>SystemAssigned is refused. | <pre>map(object({<br/>    data_json = string<br/><br/>    name                 = optional(string)<br/>    display_name         = optional(string)<br/>    description          = optional(string)<br/>    category             = optional(string, "sentinel")<br/>    storage_container_id = optional(string)<br/>    tags                 = optional(map(string))<br/><br/>    # Identity. Unset or type "None" means no identity; UserAssigned only (Azure takes no<br/>    # system-assigned identity on a workbook).<br/>    identity = optional(object({<br/>      type         = string<br/>      identity_ids = optional(list(string))<br/>    }))<br/>  }))</pre> | `{}` | no |
| <a name="input_workspace_id"></a> [workspace\_id](#input\_workspace\_id) | The Sentinel workspace the workbooks belong to. Accepts either the Log Analytics workspace id or<br/>the sentinel module's onboarding\_id (an onboardingStates id): the workspace id is parsed back out<br/>of it. It becomes each workbook's source (lowercased, as the API demands) so they appear in the<br/>workspace's Sentinel workbook gallery, and it is injected as the fallback resource id so catalog<br/>queries run against the right workspace. | `string` | n/a | yes |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_example_incident_ids"></a> [example\_incident\_ids](#output\_example\_incident\_ids) | Map of example incident label to its id (empty unless create\_example\_incidents is on). |
| <a name="output_workbook_ids"></a> [workbook\_ids](#output\_workbook\_ids) | Map of workbook label to its id. |
| <a name="output_workbook_ids_zipmap"></a> [workbook\_ids\_zipmap](#output\_workbook\_ids\_zipmap) | Map of workbook label to { name, id }, for easy composition with other modules (metadata parent\_id, for example). |
| <a name="output_workbook_names"></a> [workbook\_names](#output\_workbook\_names) | Map of workbook label to the workbook's UUID name (deterministic unless overridden). |
| <a name="output_workbook_template_ids"></a> [workbook\_template\_ids](#output\_workbook\_template\_ids) | Map of template label to its id. |
| <a name="output_workbook_template_ids_zipmap"></a> [workbook\_template\_ids\_zipmap](#output\_workbook\_template\_ids\_zipmap) | Map of template label to { name, id }, for easy composition with other modules. |
| <a name="output_workbook_templates"></a> [workbook\_templates](#output\_workbook\_templates) | Map of template label to the full workbook template object. |
| <a name="output_workbooks"></a> [workbooks](#output\_workbooks) | Map of workbook label (catalog and custom) to the full workbook object. |
| <a name="output_workspace_id"></a> [workspace\_id](#output\_workspace\_id) | The Log Analytics workspace id the workbooks are pinned to (parsed from an onboarding id when one was given, lowercased). |
<!-- END_TF_DOCS -->
