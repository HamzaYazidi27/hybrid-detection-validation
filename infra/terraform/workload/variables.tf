variable "subscription_id" {
  description = "Subscription ID of the lab workload subscription."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$", var.subscription_id))
    error_message = "Enter the Azure subscription ID as a GUID."
  }
}

variable "tenant_id" {
  description = "Tenant ID of the directory associated with the lab workload subscription."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$", var.tenant_id))
    error_message = "Enter the Microsoft Entra tenant ID as a GUID."
  }
}

variable "location" {
  description = "Azure region for the resource group and Log Analytics workspace."
  type        = string
}

variable "resource_group_name" {
  description = "Resource group managed by this Terraform configuration."
  type        = string
  default     = "rg-hdv-lab"
}

variable "workspace_name" {
  description = "Log Analytics workspace name. Choose a name with a unique suffix."
  type        = string
}

variable "sentinel_workspace" {
  description = "Optional workspace in a Sentinel-supported region, alongside the existing lab workspace."
  type = object({
    name     = string
    location = string
  })
  default = null
}

variable "daily_quota_gb" {
  description = "Daily Log Analytics ingestion cap in GB. Configure this for the expected lab traffic."
  type        = number
  default     = 1

  validation {
    condition     = var.daily_quota_gb > 0
    error_message = "The daily ingestion cap must be positive."
  }
}

variable "budget" {
  description = "Optional resource-group budget. Amount is in the subscription billing currency."
  type = object({
    amount         = number
    start_date     = string
    contact_emails = set(string)
  })
  default = null

  validation {
    condition = var.budget == null ? true : (
      var.budget.amount > 0 &&
      length(var.budget.contact_emails) > 0 &&
      alltrue([for email in var.budget.contact_emails : can(regex("^[^ @]+@[^ @]+$", email))]) &&
      can(formatdate("YYYY-MM-DD", var.budget.start_date)) &&
      can(regex("^[0-9]{4}-[0-9]{2}-01T00:00:00Z$", var.budget.start_date))
    )
    error_message = "Specify a positive amount, one or more email addresses, and midnight UTC on the first day of the budget month."
  }
}

variable "enable_sentinel" {
  description = "Onboard the workspace to Sentinel when the lab is ready to collect events."
  type        = bool
  default     = false
}
