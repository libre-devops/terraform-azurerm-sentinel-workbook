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

Microsoft Sentinel workbooks and gallery templates, with a curated out-of-the-box catalog.

[![CI](https://github.com/libre-devops/terraform-azurerm-sentinel-workbook/actions/workflows/ci.yml/badge.svg)](https://github.com/libre-devops/terraform-azurerm-sentinel-workbook/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/libre-devops/terraform-azurerm-sentinel-workbook?sort=semver&label=release)](https://github.com/libre-devops/terraform-azurerm-sentinel-workbook/releases/latest)
[![Terraform Registry](https://img.shields.io/badge/registry-libre--devops-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/namespaces/libre-devops)
[![License](https://img.shields.io/github/license/libre-devops/terraform-azurerm-sentinel-workbook)](./LICENSE)

---

## Overview

Sentinel workbooks are Azure Monitor workbooks (`Microsoft.Insights/workbooks`, behind the
misleadingly named `azurerm_application_insights_workbook` resource) with the `sentinel` category
and the workspace as their source. The raw resource wants a lowercase GUID for a name, lowercased
resource ids, and raw JSON bodies; this module handles all of that and ships useful content:

- **A baseline you get for free.** Calling the module deploys four purpose-built SOC workbooks by
  default, the same shape as the policy module's baseline: `incident-overview` (KPI tiles,
  severity and ownership mix, triage and closure performance, aging incidents),
  `identity-signin-analysis` (failure reasons, targeted accounts, attacking IPs, legacy auth,
  Entra risk events), `ingestion-health` (billable volume, ingestion anomaly detection, stale
  tables, quiet agents), and `detection-activity` (rule noise, MITRE tactic coverage,
  alert-to-incident conversion, tuning candidates). Every panel honours a shared time range
  parameter, grids carry severity icons and heatmaps, and the workspace is injected as each
  workbook's query target. Tune or drop individual ones through `baseline_overrides`; turn the
  set off with `baseline_enabled = false`.
- **See them in full flow.** `create_example_incidents = true` seeds six clearly labelled
  incidents through the Sentinel incidents API (plain ARM via azapi, no logic app): all
  severities, open and unassigned states, and classified noise closures, so the incident and
  detection panels render with data on a fresh workspace. Off by default; destroy removes them.
- **Custom workbooks without the sharp edges.** Paste the portal Advanced Editor's Gallery
  Template JSON into `data_json`: names become deterministic lowercase UUIDs derived from your
  label (stable plans, `name` override for adoption), the source id is lowercased as the API
  demands, the category defaults to `sentinel`, and a check flags bodies exported from a
  different workspace (they would silently query the wrong place).
- **Gallery templates.** `workbook_templates` land in the workbook gallery's Templates tab for
  self-serve instantiation, defaulting into the Sentinel gallery
  (`microsoft.securityinsightsarg/sentinel`).
- **Bring-your-own-storage supported.** `storage_container_id` and an identity travel together
  (validated: one without the other is always a mistake). Azure takes only a user-assigned
  identity on a workbook, so there is no default identity: set
  `identity = { type = "UserAssigned", identity_ids = [...] }`; `SystemAssigned` is refused.
- **Explicit onboarding dependency.** `workspace_id` accepts the sentinel module's
  `onboarding_id` (or a plain workspace id) and parses the workspace id back out of it.

Requires Terraform >= 1.17, azurerm >= 5.0, and azapi >= 2.0 (the incident seeding). Pairs with
[`libre-devops/sentinel/azurerm`](https://registry.terraform.io/modules/libre-devops/sentinel/azurerm/latest),
which owns the workspace onboarding.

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

  # The baseline deploys by itself; tune it rather than define it.
  baseline_overrides = {
    "identity-signin-analysis" = { display_name = "Identity attack surface" }
  }

  workbooks = {
    "our-soc-dashboard" = {
      data_json = file("${path.module}/workbooks/soc-dashboard.json")
    }
  }
}
```

## Upgrading from 5.0.x to 5.1.0

The workbook identity takes the same input shape as every other libre-devops module. Nothing
changes for a workbook that leaves `identity` unset: it still has no identity, and the plan shows
no change to it.

- `identity = { type = "SystemAssigned" }` is now refused at plan. Azure takes only a user-assigned
  identity on `Microsoft.Insights/workbooks`, so it refused that type at apply before.
- `identity = { type = "None" }` is accepted and means no identity, the same as leaving it unset.
- 5.1.0 checks at plan time that `identity_ids` is set for `UserAssigned` and only then.

## Examples

- [`examples/minimal`](./examples/minimal) - nothing but placement: the baseline arrives free on
  a freshly onboarded workspace.
- [`examples/complete`](./examples/complete) - the baseline tuned through overrides, a custom
  workbook from inline JSON, a gallery template in the Sentinel Templates tab, and the example
  incidents seeded so everything renders in full flow.
- [`examples/suite`](./examples/suite) - fourteen workbooks for operations, identity, detection
  coverage, cost and the Defender products, with sample data built in.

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
| <a name="input_baseline_enabled"></a> [baseline\_enabled](#input\_baseline\_enabled) | Deploy the out-of-the-box baseline workbooks. On by default: calling the module gets you the curated SOC set for free (the same shape as the policy module's baseline); disable individual ones or tune them through baseline\_overrides. | `bool` | `true` | no |
| <a name="input_baseline_overrides"></a> [baseline\_overrides](#input\_baseline\_overrides) | Per-workbook tuning of the baseline, keyed by baseline name. Set enabled = false to drop one,<br/>or override its display\_name, category, or tags; everything else keeps the curated defaults.<br/>The baseline: incident-overview (volume, severity and ownership mix, triage and closure<br/>performance, aging incidents), identity-signin-analysis (failed sign-in pressure by reason,<br/>targeted accounts, attacking IPs, legacy auth, Entra risk events), ingestion-health (billable<br/>volume, ingestion anomalies, stale tables, quiet agents), and detection-activity (rule noise,<br/>MITRE tactic coverage, alert-to-incident conversion, tuning candidates). | <pre>map(object({<br/>    enabled      = optional(bool, true)<br/>    display_name = optional(string)<br/>    category     = optional(string)<br/>    tags         = optional(map(string))<br/>  }))</pre> | `{}` | no |
| <a name="input_create_example_incidents"></a> [create\_example\_incidents](#input\_create\_example\_incidents) | Seed a small set of clearly labelled example incidents (via the Sentinel incidents API, the same<br/>surface as the portal's manual incident creation) so the baseline workbooks render in full flow<br/>instead of empty panels. Every title is prefixed "[Example]", the mix covers severities, statuses,<br/>and a noise closure, and destroying the module removes them. Requires the workspace to be<br/>onboarded to Sentinel. For demo and development workspaces; leave off in production. | `bool` | `false` | no |
| <a name="input_location"></a> [location](#input\_location) | The Azure region the workbooks live in. | `string` | n/a | yes |
| <a name="input_resource_group_id"></a> [resource\_group\_id](#input\_resource\_group\_id) | The id of the resource group the workbooks land in (workbooks are Microsoft.Insights resources, resource group scoped). Parsed for the resource group name. | `string` | n/a | yes |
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
