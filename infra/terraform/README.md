# Terraform: Azure infrastructure

**Phase 1 starter.** The [workload configuration](workload/) defines a lab resource group and a
Log Analytics workspace with a 1 GB/day ingestion cap and 30-day retention by default. A
resource-group budget with alerts at 50%, 80%, and 100% and Sentinel onboarding can be enabled
through variables.

## Prepare the first plan

1. In Azure Portal, open the lab subscription and verify its status, directory, permissions and
   credit in the Education Hub. A student offer does not establish that the directory is a
   dedicated lab tenant. Check the directory separately before configuring Entra synchronization.
2. Select the confirmed lab subscription in Azure CLI. If the portal and CLI show different
   subscriptions, sign in to the correct directory. Keep the subscription ID and tenant ID in
   local configuration.

   ```sh
   az login --tenant <lab-tenant-id>
   az account set --subscription <lab-subscription-id>
   az account show --query '{name:name,state:state}' --output table
   ```

3. From the repository root, copy and edit the sample. Use a region supported by the subscription
   and a workspace name with your own suffix. Keep `enable_sentinel = false` for the base plan.
   To include a budget, provide the amount in the subscription billing currency, the first day
   of the current UTC month and notification contacts. Confirm this scope is available in
   Cost Management if the offer restricts budget operations.

   ```sh
   cd infra/terraform/workload
   cp lab.tfvars.example lab.tfvars
   terraform init
   terraform fmt -check
   terraform validate
   terraform plan -var-file=lab.tfvars -out=base.tfplan
   terraform show base.tfplan
   ```

4. Review the plan with the owner and obtain explicit approval before applying it. Provider
   auto-registration is disabled so the plan does not implicitly register providers. Review and
   register any missing providers before apply, starting with `Microsoft.OperationalInsights`
   and adding `Microsoft.Consumption` for the budget and `Microsoft.SecurityInsights` for
   Sentinel as needed.

For a portal deployment, the equivalent first resources are **Groupes de ressources** and
**Espaces de travail Log Analytics**. The portal also exposes the workspace daily cap and
Cost Management budgets. If the resources were already created manually, import them before
applying the Terraform configuration to the same target.

If the existing workspace is in a region where Sentinel is unavailable, set the optional
`sentinel_workspace` object to a new workspace name and supported location (such as
`francecentral`). Terraform retains the existing workspace and creates the new one in the
same resource group. Use `workspace_name` and `workspace_resource_id` outputs to target the
active workspace for Sentinel and collection rules.

## Connect the lab

1. When the binôme has forwarded the first AD event into **ForwardedEvents** on `WEC01`,
   enable Sentinel on the existing workspace with a reviewed plan using `enable_sentinel = true`.
   In the Defender portal, use **Windows Forwarded Events** for the lab data connector.
2. Apply and verify the Arc agent lockdown on `WEC01` before onboarding that VM to Arc. Install
   Azure Monitor Agent and associate a DCR with the Arc resource. Use the lab workspace as the
   destination and start by filtering for event 4728. The source for this DCR is
   `ForwardedEvents`. The resulting table is `WindowsEvent`.
3. Verify telemetry in Log Analytics and create the first lab rule in Sentinel once the event
   is visible.

   ```kusto
   WindowsEvent
   | where TimeGenerated > ago(1h) and EventID == 4728
   | project TimeGenerated, Computer, EventID, EventData
   | order by TimeGenerated desc
   ```

4. Use the dedicated Entra lab tenant for `SYNC01`. Test diagnostic export to the workspace as a
   separate step and record the result for LIC-001 (`AuditLogs`) and LIC-003 (service-principal
   sign-ins) where applicable.

References: [Azure for Students budgets](https://learn.microsoft.com/azure/education-hub/navigate-costs),
[Sentinel onboarding](https://learn.microsoft.com/azure/sentinel/quickstart-onboard),
[Windows Forwarded Events](https://learn.microsoft.com/azure/sentinel/connect-services-windows-based),
and [license gates](../../docs/cost-and-licensing.md#4-empirical-licensing-gates).

## Planned layout

| Root module | Subscription | Content | Who applies |
|---|---|---|---|
| `workload/` | Workload (lab) subscription | Resource groups, Log Analytics workspace, Sentinel, DCRs, Activity log and Entra diagnostic settings, Arc resource group for **WEC01**, budgets, tags, workspace-scoped CI role assignments | Owner, manually, after review |
| `tier0/` (optional) | **Dedicated Tier 0 subscription**, only if it exists ([ADR-0011](../../docs/adr/0011-tier0-arc-isolation-wef-fallback.md)) | Arc resource group for DC01/SYNC01, Activity log export, no policy assignments with remediation | Owner only. **No CI identity can plan or apply it** |

## Rules

- `terraform apply` is a manual action and runs only after explicit approval.
- State and `*.tfvars` are never committed (see `.gitignore`); the backend is decided in Phase 1.
- CI role assignments are scoped to the **workspace resource**, never to a resource group,
  subscription or Arc resource.
- CI will run `fmt`, `validate`, `tflint` and an IaC security scan, never `apply`.
