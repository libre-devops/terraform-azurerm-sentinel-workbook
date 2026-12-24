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
