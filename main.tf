locals {
  rg = provider::azurerm::parse_resource_id(var.resource_group_id)

  # The workspace id, parsed back out of an onboarding (onboardingStates) id when given one. Two
  # casings on purpose: azapi round-trips the ARM-canonical casing into state (lowercasing it
  # would force perpetual replacement of the incidents), while the workbooks API rejects
  # uppercase in source ids.
  workspace_id_raw = can(regex("(?i)/providers/Microsoft.SecurityInsights/onboardingStates/", var.workspace_id)) ? regex("(?i)^(.*)/providers/Microsoft\\.SecurityInsights/onboardingStates/[^/]*$", var.workspace_id)[0] : var.workspace_id
  workspace_id     = lower(local.workspace_id_raw)

  # The shipped workbooks: files/catalog/<key>.json, written by tools/workbooks. The baseline is
  # deployed by default, the suite is opt-in.
  baseline_display_names = {
    detection-activity       = "Detection and automation activity"
    identity-signin-analysis = "Identity and sign-in analysis"
    incident-overview        = "Incident operations overview"
    ingestion-health         = "Ingestion and connector health"
  }

  suite_display_names = {
    account-compromise    = "Account compromise"
    configuration-changes = "Configuration changes"
    defender-cloud-apps   = "Microsoft Defender for Cloud Apps"
    defender-endpoint     = "Microsoft Defender for Endpoint"
    defender-identity     = "Microsoft Defender for Identity"
    defender-office-365   = "Microsoft Defender for Office 365"
    detection-coverage    = "Detection coverage"
    entity-investigation  = "Entity investigation"
    incident-correlation  = "Incident correlation"
    ingestion-cost        = "Ingestion cost"
    shift-handover        = "Shift handover"
  }

  catalog_display_names = merge(local.baseline_display_names, local.suite_display_names)

  # What gets deployed: the baseline with baseline_enabled, the suite with suite_enabled or, one by
  # one, when baseline_overrides names a workbook. enabled = false drops any of them.
  catalog_set = {
    for name in keys(local.catalog_display_names) : name => lookup(var.baseline_overrides, name, {
      enabled      = true
      display_name = null
      category     = null
      tags         = null
    })
    if try(var.baseline_overrides[name].enabled, true) && (
      contains(keys(local.baseline_display_names), name)
      ? var.baseline_enabled
      : var.suite_enabled || contains(keys(var.baseline_overrides), name)
    )
  }

  # Each file has one Data setting, on live. sample_data_enabled starts it on sample.
  catalog_bodies = {
    for name in keys(local.catalog_set) : name => jsondecode(replace(
      file("${path.module}/files/catalog/${name}.json"),
      "\"value\": \"live\"",
      "\"value\": \"${var.sample_data_enabled ? "sample" : "live"}\""
    ))
  }

  # Custom workbook bodies get the same fallback resource id unless the caller already set one.
  custom_bodies = {
    for label, w in var.workbooks : label => jsonencode(merge(
      { fallbackResourceIds = [local.workspace_id] },
      jsondecode(w.data_json)
    ))
  }

  # One combined map drives the resource. Azure requires lowercase UUID names: derived
  # deterministically from the label so plans stay stable, overridable for adoption.
  all_workbooks = merge(
    {
      for name, c in local.catalog_set : name => {
        name         = uuidv5("url", "libre-devops/sentinel-workbook/catalog/${name}")
        display_name = coalesce(c.display_name, local.catalog_display_names[name])
        # The workspace goes in as the fallback resource id, so the queries run there when opened.
        data_json = jsonencode(merge(local.catalog_bodies[name], { fallbackResourceIds = [local.workspace_id] }))
        # The line under the title.
        description          = split("\n", local.catalog_bodies[name].items[0].content.json)[1]
        category             = coalesce(c.category, "sentinel")
        storage_container_id = null
        tags                 = c.tags
        identity             = null
      }
    },
    {
      for label, w in var.workbooks : label => {
        name                 = coalesce(w.name, uuidv5("url", "libre-devops/sentinel-workbook/${label}"))
        display_name         = coalesce(w.display_name, label)
        data_json            = local.custom_bodies[label]
        description          = w.description
        category             = w.category
        storage_container_id = w.storage_container_id
        tags                 = w.tags
        # No identity unless the caller sets a user-assigned one: type "None" means none.
        identity = w.identity == null ? null : w.identity.type == "None" ? null : w.identity
      }
    },
  )
}

resource "azurerm_application_insights_workbook" "this" {
  for_each = local.all_workbooks

  resource_group_name = local.rg.resource_group_name
  location            = var.location
  tags                = merge(var.tags, coalesce(each.value.tags, {}))

  name         = each.value.name
  display_name = each.value.display_name
  data_json    = each.value.data_json
  description  = each.value.description
  category     = each.value.category
  source_id    = local.workspace_id

  storage_container_id = each.value.storage_container_id

  dynamic "identity" {
    for_each = each.value.identity != null ? [each.value.identity] : []

    content {
      type         = identity.value.type
      identity_ids = identity.value.identity_ids
    }
  }
}

# Example incidents: the Sentinel incidents API is plain ARM, so azapi creates them directly (no
# logic app, no raw HTTP), and destroy removes them. The mix covers the severities, open and closed
# states, an unassigned incident, and benign and false positive closures.
locals {
  # Every entry carries the full shape (nulls where unused) and the gate rides through a filtered
  # for instead of a ternary: conditional branches must unify types.
  example_incidents = merge([for set in [{
    "example-bruteforce" = {
      title                  = "[Example] Brute force attack against a privileged account"
      severity               = "High"
      status                 = "Active"
      description            = "Example incident seeded by terraform-azurerm-sentinel-workbook so the baseline workbooks render with data. Safe to close or delete."
      classification         = null
      classification_reason  = null
      classification_comment = null
    }
    "example-impossible-travel" = {
      title                  = "[Example] Impossible travel for user account"
      severity               = "High"
      status                 = "New"
      description            = "Example incident seeded by terraform-azurerm-sentinel-workbook. Deliberately unassigned so the new-and-unassigned KPI registers."
      classification         = null
      classification_reason  = null
      classification_comment = null
    }
    "example-malware" = {
      title                  = "[Example] Malware detected on workstation"
      severity               = "Medium"
      status                 = "Active"
      description            = "Example incident seeded by terraform-azurerm-sentinel-workbook. Safe to close or delete."
      classification         = null
      classification_reason  = null
      classification_comment = null
    }
    "example-phishing" = {
      title                  = "[Example] Phishing email reported by user"
      severity               = "Medium"
      status                 = "Closed"
      description            = "Example incident seeded by terraform-azurerm-sentinel-workbook, closed as expected noise so the closure and tuning panels register."
      classification         = "BenignPositive"
      classification_reason  = "SuspiciousButExpected"
      classification_comment = "Simulated phishing exercise."
    }
    "example-scanner" = {
      title                  = "[Example] Vulnerability scanner traffic flagged"
      severity               = "Low"
      status                 = "Closed"
      description            = "Example incident seeded by terraform-azurerm-sentinel-workbook, closed as a false positive."
      classification         = "FalsePositive"
      classification_reason  = "InaccurateData"
      classification_comment = "Known scanner appliance."
    }
    "example-legacy-auth" = {
      title                  = "[Example] Legacy authentication attempt observed"
      severity               = "Informational"
      status                 = "New"
      description            = "Example incident seeded by terraform-azurerm-sentinel-workbook. Safe to close or delete."
      classification         = null
      classification_reason  = null
      classification_comment = null
    }
  }] : set if var.create_example_incidents]...)
}

resource "azapi_resource" "example_incident" {
  for_each = local.example_incidents

  type      = "Microsoft.SecurityInsights/incidents@2024-03-01"
  name      = uuidv5("url", "libre-devops/sentinel-workbook/incident/${each.key}")
  parent_id = local.workspace_id_raw

  body = {
    properties = merge(
      {
        title       = each.value.title
        severity    = each.value.severity
        status      = each.value.status
        description = each.value.description
      },
      each.value.status == "Closed" ? {
        classification        = each.value.classification
        classificationReason  = each.value.classification_reason
        classificationComment = each.value.classification_comment
      } : {},
    )
  }

  # The service stamps bookkeeping properties (incident number, URLs, timestamps) onto the
  # resource after create; azapi only tracks the configured body, so no ignore_changes needed.
  schema_validation_enabled = false
}

resource "azurerm_application_insights_workbook_template" "this" {
  for_each = var.workbook_templates

  resource_group_name = local.rg.resource_group_name
  location            = var.location
  tags                = merge(var.tags, coalesce(each.value.tags, {}))

  name          = each.key
  template_data = each.value.template_data
  author        = each.value.author
  priority      = each.value.priority
  localized     = each.value.localized

  dynamic "galleries" {
    for_each = coalesce(each.value.galleries, [
      { category = "Libre DevOps", name = each.key, order = null, resource_type = "microsoft.securityinsightsarg/sentinel", type = "workbook" }
    ])

    content {
      category      = galleries.value.category
      name          = coalesce(galleries.value.name, each.key)
      order         = galleries.value.order
      resource_type = galleries.value.resource_type
      type          = galleries.value.type
    }
  }
}
