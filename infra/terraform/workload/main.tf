terraform {
  required_version = ">= 1.6, < 2.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}

  subscription_id                 = var.subscription_id
  tenant_id                       = var.tenant_id
  resource_provider_registrations = "none"
}

locals {
  tags = {
    project = "hdv"
    env     = "lab"
  }

  active_workspace = var.sentinel_workspace == null ? azurerm_log_analytics_workspace.lab : azurerm_log_analytics_workspace.sentinel[0]
}

resource "azurerm_resource_group" "lab" {
  name     = var.resource_group_name
  location = var.location
  tags     = local.tags
}

resource "azurerm_log_analytics_workspace" "lab" {
  name                = var.workspace_name
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  daily_quota_gb      = var.daily_quota_gb
  tags                = local.tags
}

resource "azurerm_log_analytics_workspace" "sentinel" {
  count = var.sentinel_workspace == null ? 0 : 1

  name                = var.sentinel_workspace.name
  location            = var.sentinel_workspace.location
  resource_group_name = azurerm_resource_group.lab.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  daily_quota_gb      = var.daily_quota_gb
  tags                = local.tags
}

resource "azurerm_consumption_budget_resource_group" "lab" {
  count = var.budget == null ? 0 : 1

  name              = "budget-hdv-lab"
  resource_group_id = azurerm_resource_group.lab.id
  amount            = var.budget.amount
  time_grain        = "Monthly"

  time_period {
    start_date = var.budget.start_date
  }

  dynamic "notification" {
    for_each = toset([50, 80, 100])

    content {
      operator       = "GreaterThanOrEqualTo"
      threshold      = notification.value
      threshold_type = "Actual"
      contact_emails = var.budget.contact_emails
    }
  }
}

resource "azurerm_sentinel_log_analytics_workspace_onboarding" "lab" {
  count = var.enable_sentinel ? 1 : 0

  workspace_id = local.active_workspace.id
}
