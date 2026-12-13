provider "azurerm" {
  features {}

  # azurerm 5 registers no resource providers by default, so name the ones this example needs: the
  # workbooks and templates, the Log Analytics workspace, and its Sentinel onboarding and incidents
  # (registration is per subscription, so this covers the azapi incidents too).
  resource_providers_to_register = [
    "Microsoft.Insights",
    "Microsoft.OperationalInsights",
    "Microsoft.SecurityInsights",
  ]

  storage_use_azuread = true
  use_oidc            = true
}

# azapi seeds the example incidents through the Sentinel incidents API; it authenticates exactly
# like azurerm (OIDC in CI, az CLI locally).
provider "azapi" {
  use_oidc = true
}
