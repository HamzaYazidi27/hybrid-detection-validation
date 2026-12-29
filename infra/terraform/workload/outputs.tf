output "resource_group_name" {
  description = "Resource group for the lab workspace."
  value       = azurerm_resource_group.lab.name
}

output "workspace_name" {
  description = "Active Log Analytics workspace name for the lab."
  value       = local.active_workspace.name
}

output "workspace_resource_id" {
  description = "ARM resource ID for Sentinel, diagnostic settings, and DCRs."
  value       = local.active_workspace.id
}
