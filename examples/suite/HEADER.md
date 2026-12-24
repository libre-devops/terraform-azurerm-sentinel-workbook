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
