variable "baseline_enabled" {
  description = "Deploy the four baseline workbooks: incident-overview, identity-signin-analysis, ingestion-health and detection-activity. On by default. Drop or change single ones with baseline_overrides."
  type        = bool
  default     = true
  nullable    = false
}

variable "baseline_overrides" {
  description = <<DESC
Settings for single shipped workbooks, by key (the README lists the keys). Set enabled = false to
leave one out, or change its display_name, category or tags. A suite workbook named here is deployed
even when suite_enabled is false, so { "shift-handover" = {} } adds just that one. Links between the
workbooks find the other one by its display name.
DESC

  type = map(object({
    enabled      = optional(bool, true)
    display_name = optional(string)
    category     = optional(string)
    tags         = optional(map(string))
  }))
  default = {}

  validation {
    condition     = alltrue([for name in keys(var.baseline_overrides) : contains(keys(local.catalog_display_names), name)])
    error_message = "baseline_overrides keys must be keys of shipped workbooks: ${join(", ", keys(local.catalog_display_names))}."
  }
}

variable "create_example_incidents" {
  description = <<DESC
Seed a small set of clearly labelled example incidents (via the Sentinel incidents API, the same
surface as the portal's manual incident creation), so the workspace has incidents to look at. Every
title is prefixed "[Example]", the mix covers severities, statuses and closures, and destroying the
module removes them. Requires the workspace to be onboarded to Sentinel. For demo and development
workspaces; leave off in production. To see the shipped workbooks with data without adding anything
to the workspace, use sample_data_enabled.
DESC

  type     = bool
  default  = false
  nullable = false
}

variable "location" {
  description = "The Azure region the workbooks live in."
  type        = string
  nullable    = false
}

variable "resource_group_id" {
  description = "The id of the resource group the workbooks land in (workbooks are Microsoft.Insights resources, resource group scoped). Parsed for the resource group name."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("(?i)^/subscriptions/[^/]+/resourceGroups/[^/]+$", var.resource_group_id))
    error_message = "resource_group_id must be a resource group id (/subscriptions/<sub>/resourceGroups/<name>)."
  }
}

variable "sample_data_enabled" {
  description = "Open the shipped workbooks on their built-in sample data instead of the workspace's own. Anyone can switch between the two on the page, with the Data setting."
  type        = bool
  default     = false
  nullable    = false
}

variable "suite_enabled" {
  description = "Deploy the other eleven shipped workbooks as well: shift handover, incident correlation, entity investigation, account compromise, detection coverage, ingestion cost, configuration changes, and one each for Defender for Endpoint, Office 365, Identity and Cloud Apps. Off by default. Add single ones with baseline_overrides."
  type        = bool
  default     = false
  nullable    = false
}

variable "tags" {
  description = "Tags applied to every workbook and template (merged with any per-item tags)."
  type        = map(string)
  default     = {}
}

variable "workbook_templates" {
  description = <<DESC
Workbook gallery templates keyed by a label. Templates appear in the workbook gallery's Templates
tab for self-serve instantiation instead of cluttering saved workbooks. template_data is the
template JSON; galleries defaults to the Sentinel workbook gallery
(microsoft.securityinsightsarg/sentinel) under the given category.
DESC

  type = map(object({
    template_data = string

    author    = optional(string)
    priority  = optional(number)
    localized = optional(string)
    tags      = optional(map(string))

    galleries = optional(list(object({
      category      = string
      name          = optional(string)
      order         = optional(number)
      resource_type = optional(string, "microsoft.securityinsightsarg/sentinel")
      type          = optional(string, "workbook")
    })))
  }))
  default = {}

  validation {
    condition     = alltrue([for t in values(var.workbook_templates) : can(jsondecode(t.template_data))])
    error_message = "template_data must be valid JSON."
  }

  validation {
    condition     = alltrue([for t in values(var.workbook_templates) : t.localized == null ? true : can(jsondecode(t.localized))])
    error_message = "localized, when set, must be a valid JSON string of localized template payloads."
  }
}

variable "workbooks" {
  description = <<DESC
Custom workbooks keyed by a label that doubles as the display name unless display_name is set.
data_json is the workbook body (the JSON from the portal's Advanced Editor, "Gallery Template"
format); the module injects the workspace as the fallback resource id unless the body already
carries one. Azure requires the resource name to be a lowercase UUID: the module derives a
deterministic one from the label (uuidv5); set name to adopt an existing workbook. category
defaults to sentinel so the workbook lands in the Sentinel gallery.

storage_container_id (bring-your-own storage for the workbook content) requires an identity with
data-plane rights on the container, and the two must travel together. Azure takes only a
user-assigned identity on a workbook, so there is no default identity: unset (or
{ type = "None" }) means none, { type = "UserAssigned", identity_ids = [...] } sets one, and
SystemAssigned is refused.
DESC

  type = map(object({
    data_json = string

    name                 = optional(string)
    display_name         = optional(string)
    description          = optional(string)
    category             = optional(string, "sentinel")
    storage_container_id = optional(string)
    tags                 = optional(map(string))

    # Identity. Unset or type "None" means no identity; UserAssigned only (Azure takes no
    # system-assigned identity on a workbook).
    identity = optional(object({
      type         = string
      identity_ids = optional(list(string))
    }))
  }))
  default = {}

  validation {
    condition     = alltrue([for w in values(var.workbooks) : can(jsondecode(w.data_json))])
    error_message = "data_json must be valid JSON (the workbook body from the portal's Advanced Editor)."
  }

  validation {
    condition     = alltrue([for w in values(var.workbooks) : w.name == null ? true : can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", w.name))])
    error_message = "name, when set, must be a lowercase UUID (Azure requires workbook names to be lowercase GUIDs); leave it unset for a deterministic UUID derived from the label."
  }

  validation {
    condition     = alltrue([for w in values(var.workbooks) : (w.storage_container_id == null) == (w.identity == null || try(w.identity.type, "") == "None")])
    error_message = "storage_container_id and identity travel together: bring-your-own-storage workbooks need an identity with rights on the container, and an identity has no purpose without the storage."
  }

  validation {
    condition = alltrue([
      for w in values(var.workbooks) :
      w.identity == null || contains(["None", "UserAssigned"], try(w.identity.type, ""))
    ])
    error_message = "identity.type must be None or UserAssigned: Azure takes only a user-assigned identity on a workbook, so SystemAssigned is refused and there is no default identity."
  }

  validation {
    condition = alltrue([
      for w in values(var.workbooks) : w.identity == null ? true : (
        strcontains(try(w.identity.type, ""), "UserAssigned") ? length(coalesce(try(w.identity.identity_ids, null), [])) > 0 : length(coalesce(try(w.identity.identity_ids, null), [])) == 0
      )
    ])
    error_message = "identity_ids is required for a UserAssigned identity type and not allowed for None."
  }
}

variable "workspace_id" {
  description = <<DESC
The Sentinel workspace the workbooks belong to. Accepts either the Log Analytics workspace id or
the sentinel module's onboarding_id (an onboardingStates id): the workspace id is parsed back out
of it. It becomes each workbook's source (lowercased, as the API demands) so they appear in the
workspace's Sentinel workbook gallery, and it is injected as the fallback resource id so catalog
queries run against the right workspace.
DESC

  type     = string
  nullable = false

  validation {
    condition     = can(regex("(?i)/providers/Microsoft.OperationalInsights/workspaces/[^/]+$", var.workspace_id)) || can(regex("(?i)/providers/Microsoft.OperationalInsights/workspaces/[^/]+/providers/Microsoft.SecurityInsights/onboardingStates/", var.workspace_id))
    error_message = "workspace_id must be a Log Analytics workspace id or a Sentinel onboarding (onboardingStates) id."
  }
}
