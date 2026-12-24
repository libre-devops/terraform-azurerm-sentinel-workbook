variable "data" {
  description = "What the workbooks open on: \"live\" or \"sample\". Defaults to live for an existing workspace and sample for the one the example builds. Anyone can switch it on the page."
  type        = string
  default     = null

  validation {
    condition     = var.data == null || contains(["live", "sample"], coalesce(var.data, "live"))
    error_message = "data must be \"live\" or \"sample\"."
  }
}

variable "deployed_branch" {
  description = "Git branch the deployment came from. Auto-filled in CI from TF_VAR_deployed_branch."
  type        = string
  default     = ""
}

variable "deployed_repo" {
  description = "Repository URL the deployment came from. Auto-filled in CI from TF_VAR_deployed_repo."
  type        = string
  default     = ""
}

variable "loc" {
  description = "Outfix: short Azure region code used in resource names (for example uks)."
  type        = string
  default     = "uks"
}

variable "regions" {
  description = "Map of short region codes to Azure region slugs."
  type        = map(string)
  default = {
    uks = "uksouth"
    ukw = "ukwest"
    eus = "eastus"
    euw = "westeurope"
  }
}

variable "short" {
  description = "Infix: short product code used in resource names."
  type        = string
  default     = "ldo"
}

variable "workspace_id" {
  description = "Resource id of the Microsoft Sentinel workspace to attach the workbooks to. Leave empty to build a new, empty one."
  type        = string
  default     = null
}
