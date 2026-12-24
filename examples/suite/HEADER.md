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
