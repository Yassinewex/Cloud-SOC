// The place where the logs are kept and searched, with Microsoft Sentinel on top

param name string
param location string
param retentionDays int
param dailyCapGb int
param tags object

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'log-${name}'
  location: location
  tags: tags
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: retentionDays
    workspaceCapping: { dailyQuotaGb: dailyCapGb }
    features: {
      // Nobody reads the logs with a shared key: each person uses their own account
      disableLocalAuth: true
      enableLogAccessUsingOnlyResourcePermissions: true
    }
  }
}

resource sentinel 'Microsoft.SecurityInsights/onboardingStates@2024-03-01' = {
  scope: workspace
  name: 'default'
  properties: {}
}

// Who read the logs: the guard is watched too
resource audit 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  scope: workspace
  name: 'audit'
  properties: {
    workspaceId: workspace.id
    logs: [
      {
        category: 'Audit'
        enabled: true
      }
    ]
  }
}

resource lock 'Microsoft.Authorization/locks@2020-05-01' = {
  scope: workspace
  name: 'keep-the-logs'
  properties: {
    level: 'CanNotDelete'
    notes: 'An attacker who wants to hide deletes the logs first.'
  }
  dependsOn: [sentinel]
}

output id string = workspace.id
output name string = workspace.name
