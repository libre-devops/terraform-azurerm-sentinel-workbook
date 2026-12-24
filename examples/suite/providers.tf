provider "azurerm" {
  features {}

  # azurerm 5 registers no resource providers by default, so name the ones this example needs: the
  # workbooks, the Log Analytics workspace and its Sentinel onboarding.
  resource_providers_to_register = [
    "Microsoft.Insights",
    "Microsoft.OperationalInsights",
    "Microsoft.SecurityInsights",
  ]

  storage_use_azuread = true
  use_oidc            = true
}

# The module declares azapi for its example incidents, which the suite does not create. It
# authenticates exactly like azurerm (OIDC in CI, az CLI locally).
provider "azapi" {
  use_oidc = true
}
