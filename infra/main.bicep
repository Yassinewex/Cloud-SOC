// The whole platform. Deploy it with: az deployment sub create --location westeurope --template-file infra/main.bicep --parameters infra/main.bicepparam
targetScope = 'subscription'

@description('Short name used in every resource.')
@minLength(3)
@maxLength(12)
param name string = 'cloudsoc'

@description('Region of the resources.')
param location string = deployment().location

@description('Days during which the logs can be searched. The first 90 days are free with Microsoft Sentinel.')
@minValue(30)
@maxValue(730)
param retentionDays int = 90

@description('Stop reading logs after this quantity in a day, in GB. Protects against a surprise on the bill.')
param dailyCapGb int = 1

@description('Send an email when the month costs more than this, in the currency of the subscription.')
param monthlyBudget int = 20

@description('Who receives the warning about the budget.')
param contactEmail string

@description('First day of the budget: the first day of a month.')
param budgetStart string = utcNow('yyyy-MM-01')

@description('Send the sign-ins and the audit log of Entra ID. Needs the role Security Administrator, and a licence Entra ID P1 or P2 for the sign-ins.')
param connectEntra bool = false

@description('Groups of rules to install. Add a group when its logs have arrived: Azure refuses a rule on a table that does not exist yet.')
@allowed(['identity', 'azure', 'data', 'mail', 'linked', 'local'])
param ruleGroups array = []

var tags = { project: 'Cloud-SOC' }

resource group 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: 'rg-${name}'
  location: location
  tags: tags
}

module workspace 'modules/workspace.bicep' = {
  name: 'workspace'
  scope: group
  params: {
    name: name
    location: location
    retentionDays: retentionDays
    dailyCapGb: dailyCapGb
    tags: tags
  }
}

module data 'modules/data.bicep' = {
  name: 'data'
  scope: group
  params: {
    name: name
    location: location
    workspaceId: workspace.outputs.id
    tags: tags
  }
}

module servers 'modules/servers.bicep' = {
  name: 'servers'
  scope: group
  params: {
    name: name
    location: location
    workspaceId: workspace.outputs.id
    tags: tags
  }
}

module detection 'modules/detection.bicep' = {
  name: 'detection'
  scope: group
  params: {
    workspaceName: workspace.outputs.name
    ruleGroups: ruleGroups
  }
}

// Everything that is done in the subscription: who created, changed or deleted what
resource activity 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'to-${name}'
  properties: {
    workspaceId: workspace.outputs.id
    logs: [
      for category in ['Administrative', 'Security', 'Alert', 'Policy']: {
        category: category
        enabled: true
      }
    ]
  }
}

resource entra 'microsoft.aadiam/diagnosticSettings@2017-04-01' = if (connectEntra) {
  scope: tenant()
  name: 'to-${name}'
  properties: {
    workspaceId: workspace.outputs.id
    logs: [
      for category in ['SignInLogs', 'AuditLogs', 'MicrosoftGraphActivityLogs']: {
        category: category
        enabled: true
      }
    ]
  }
}

resource budget 'Microsoft.Consumption/budgets@2023-11-01' = {
  name: 'budget-${name}'
  properties: {
    category: 'Cost'
    amount: monthlyBudget
    timeGrain: 'Monthly'
    timePeriod: { startDate: budgetStart }
    filter: {
      dimensions: {
        name: 'ResourceGroupName'
        operator: 'In'
        values: [group.name]
      }
    }
    notifications: {
      half: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 50
        thresholdType: 'Actual'
        contactEmails: [contactEmail]
      }
      forecast: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 100
        thresholdType: 'Forecasted'
        contactEmails: [contactEmail]
      }
    }
  }
}

output workspaceName string = workspace.outputs.name
output resourceGroupName string = group.name
output serverRuleId string = servers.outputs.ruleId
output rulesInstalled int = detection.outputs.rulesInstalled
